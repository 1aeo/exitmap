#!/usr/bin/env python3

# Copyright 2026 1AEO
#
# This file is part of exitmap.
#
# exitmap is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# exitmap is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with exitmap.  If not, see <http://www.gnu.org/licenses/>.

"""
Module to detect broken DNS resolution on Tor exit relays.

Generates a unique DNS name per relay and resolves it through that exit
with SOCKS5 RESOLVE (command 0xF0).

Modes:
- Wildcard (default): the name is under WILDCARD_DOMAIN and must resolve
  to EXPECTED_IP.
- Host (-H): the name is under the given domain and any returned address
  is accepted. SOCKS5 reply 4 is not treated as success. Tor uses reply 4
  for every resolve that produced no usable address, so that reply cannot
  separate a working resolver from a broken one.

Reply 4 is retried like other transient failures, within MAX_RETRIES and
HARD_TIMEOUT. A CLOSED stream whose reason is TORPROTOCOL means Tor
rejected a private or internal answer. That attempt is reported as
wrong_ip and is not retried. A CLOSED stream whose reason is DESTROY
means Tor closed the circuit, and a retry over that circuit cannot be
attached. That attempt is reported as dns_fail and is not retried either.

Usage:
    exitmap dnshealth                 # Wildcard mode (default)
    exitmap dnshealth -H example.com  # Host mode (no expected address)
"""
import json
import logging
import os
import re
import signal
import socket
import struct
import time
import uuid
from collections import Counter

import error
import torsocks
import util
from util import exiturl

log = logging.getLogger(__name__)

# === Configuration ===
# Wildcard domain/IP can be customized via environment variables.
# To use your own validation infrastructure:
#   export DNS_WILDCARD_DOMAIN="your.wildcard.domain.com"
#   export DNS_EXPECTED_IP="1.2.3.4"
# The domain should be a wildcard DNS record that resolves *.domain to EXPECTED_IP.
WILDCARD_DOMAIN = os.environ.get("DNS_WILDCARD_DOMAIN", "tor.exit.validator.1aeo.com")
EXPECTED_IP = os.environ.get("DNS_EXPECTED_IP", "64.65.4.1")

# Timing settings (optimal values from experiments)
QUERY_TIMEOUT = int(os.environ.get("DNS_QUERY_TIMEOUT", "45"))   # seconds per query
MAX_RETRIES = int(os.environ.get("DNS_MAX_RETRIES", "3"))        # attempts per relay
HARD_TIMEOUT = int(os.environ.get("DNS_HARD_TIMEOUT", "180"))    # max seconds per probe
RETRY_DELAY = float(os.environ.get("DNS_RETRY_DELAY", "1.0"))    # seconds between retries

# First hop tracking (set by deployment scripts via environment)
# If set, this fingerprint is used as the first hop for all circuits
FIRST_HOP = os.environ.get("EXITMAP_FIRST_HOP", None)

# Tor Metrics URL template
TOR_METRICS_URL = "https://metrics.torproject.org/rs.html#details/{}"

# SOCKS error code to status mapping
_SOCKS_ERROR_MAP = {
    1: "socks_general_failure",
    2: "socks_ruleset_blocked",
    3: "network_unreachable",
    4: "dns_fail",
    5: "connection_refused",
    6: "ttl_expired",
    7: "socks_command_unsupported",
    8: "socks_address_unsupported",
}

# How long to wait for the CLOSED reason after SOCKS reply 4.
_REPLY4_REASON_WAIT = 0.2

# Protocol-layer error prefixes for operator troubleshooting (SOCKS5 RESOLVE 0xF0):
#   DNS Error:     - exit relay's DNS resolution failed, timed out, or returned wrong IP
#   Tor Error:     - Tor SOCKS/overlay failure before a DNS answer returned
#   Tor Circuit:   - Tor circuit construction failed before DNS could be probed
#   Exitmap Error: - scanner/local-Tor failure, not the exit relay's fault
_SOCKS_ERROR_MESSAGES = {
    1: "Tor Error: SOCKS 1 - General failure",
    2: "Tor Error: SOCKS 2 - Not allowed by ruleset",
    3: "DNS Error: SOCKS 3 - Network unreachable",
    4: ("DNS Error: resolve failed (SOCKS5 reply 4): no usable answer. "
        "Possible causes: the exit returned a DNS error, the stream closed "
        "before an answer (circuit destroyed or timed out), or Tor rejected "
        "a private or internal address"),
    5: "Tor Error: SOCKS 5 - Connection refused (circuit closed before reply)",
    6: "DNS Error: SOCKS 6 - TTL expired (DNS timeout)",
    7: "Tor Error: SOCKS 7 - Command not supported",
    8: "Tor Error: SOCKS 8 - Address type not supported",
}

# SOCKS5 error codes that will not succeed on retry (policy / unsupported command or ATYP).
# Code 4 is retried unless the stream reason is TORPROTOCOL (a rejected private
# address) or DESTROY (Tor closed the circuit).
_NON_RETRYABLE_SOCKS_CODES = frozenset({2, 7, 8})

# Regex to extract SOCKS error code (compiled once)
_SOCKS_ERROR_RE = re.compile(r"(?:error\s*|0x0)([1-8])", re.IGNORECASE)


def _fmt_first_hop(first_hop):
    """Format first hop for error messages. Returns full 40-char fingerprint or '<random>'."""
    if first_hop:
        return first_hop  # Full 40-char fingerprint
    return "<random>"


def _fmt_with_hop(msg, first_hop):
    """Append first hop fingerprint to message. Always shows first hop (specific or random)."""
    return "%s (first_hop=%s)" % (msg, _fmt_first_hop(first_hop))


def _fmt_exception(err):
    """Format exception as 'Type: message' or just 'Type' if message is empty."""
    err_type = type(err).__name__
    err_str = str(err)
    return "%s: %s" % (err_type, err_str) if err_str else err_type


# Module state
destinations = None
_run_id = None
_status_counts = Counter()
_consensus = None
_stream_reasons = None
_RESULT_FILE_RE = re.compile(r"^dnshealth_[A-Za-z0-9]{40}\.json$")
_FINGERPRINT_RE = re.compile(r"^[A-F0-9]{40}$")


class HardTimeoutError(Exception):
    """Raised when probe exceeds hard timeout."""


def _timeout_handler(signum, frame):
    raise HardTimeoutError()


class _AlarmContext:
    """Context manager for SIGALRM-based hard timeout (Unix only)."""

    __slots__ = ('timeout', 'old_handler')

    def __init__(self, timeout):
        self.timeout = timeout
        self.old_handler = None

    def __enter__(self):
        try:
            self.old_handler = signal.signal(signal.SIGALRM, _timeout_handler)
            signal.alarm(self.timeout)
        except (ValueError, AttributeError):
            pass  # Not on Unix or in wrong thread
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        try:
            signal.alarm(0)
            if self.old_handler is not None:
                signal.signal(signal.SIGALRM, self.old_handler)
        except (ValueError, AttributeError):
            pass
        return False  # Don't suppress exceptions


def _normalize_ip(value):
    """Normalize IP to string."""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value if value is None else str(value)


def _parse_socks_error_code(err_str):
    """Extract SOCKS error code (1-8) from error string, or None."""
    match = _SOCKS_ERROR_RE.search(err_str)
    if match:
        code = int(match.group(1))
        if 1 <= code <= 8:
            return code
    return None


def _current_stream_id(port, started):
    """Stream id for this attempt. A close leaves the port entry so it can still be read."""
    if _stream_reasons is None or not isinstance(port, int):
        return None
    deadline = time.monotonic() + _REPLY4_REASON_WAIT
    while True:
        value = _stream_reasons.get(("p", port))
        if isinstance(value, tuple) and len(value) == 2 and value[1] >= started:
            return value[0]
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.02)


def _take_stream_reason(stream_id, started):
    """Pop the CLOSED reason for this stream, waiting briefly for reply 4."""
    if not stream_id:
        return None
    value = None
    deadline = time.monotonic() + _REPLY4_REASON_WAIT
    while _stream_reasons is not None:
        value = _stream_reasons.pop(("s", stream_id), None)
        if (isinstance(value, tuple) and len(value) == 2 and value[1] >= started):
            return str(value[0])
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.02)
    return None


def _make_result(exit_desc, domain, expected_ip, status="unknown",
                 resolved_ip=None, timing=None, error_msg=None, attempt=0, first_hop=None):
    """Create result dict - single source of truth for result structure."""
    fp = exit_desc.fingerprint
    return {
        "exit_fingerprint": fp,
        "exit_nickname": getattr(exit_desc, "nickname", "unknown"),
        "exit_address": getattr(exit_desc, "address", "unknown"),
        "tor_metrics_url": TOR_METRICS_URL.format(fp),
        "query_domain": domain,
        "expected_ip": expected_ip,
        "timestamp": time.time(),
        "run_id": _run_id,
        # "nxdomain" is the historical key for -H (no expected address).
        # It is not a claim about what SOCKS5 reply 4 means.
        "mode": "wildcard" if expected_ip else "nxdomain",
        "first_hop": first_hop,  # Full 40-char fingerprint of first hop relay
        "status": status,
        "resolved_ip": resolved_ip,
        "timing": timing,  # {total_ms, socket_ms, dns_ms}
        "error": error_msg,
        "attempt": attempt,
        "stream_reason": None,
    }


def _elapsed_ms(start_time):
    """Calculate elapsed time in milliseconds."""
    return int((time.time() - start_time) * 1000)


def _make_timing(total_start):
    """
    Create timing dict with total elapsed time.

    Note: We cannot easily split Tor circuit establishment from DNS resolution
    because both happen inside torsocks.resolve() - negotiate() is called internally.
    The total_ms includes: socket creation + Tor circuit + DNS resolution.

    Args:
        total_start: Time when measurement began

    Returns:
        dict with total_ms
    """
    now = time.time()
    total_ms = int((now - total_start) * 1000) if total_start else None
    return {"total_ms": total_ms}


def _result_path(fingerprint):
    """Path of dnshealth_<fingerprint>.json inside analysis_dir, or None.

    The fingerprint must be 40 hex characters. The resolved path must stay
    inside analysis_dir. Anything else is refused so an exit-file line cannot
    be used as a path.
    """
    if not util.analysis_dir or not fingerprint:
        return None
    fp = str(fingerprint).strip().upper()
    if not _FINGERPRINT_RE.match(fp):
        log.warning("Refusing to write a result for %r: not a relay fingerprint", fingerprint)
        return None
    root = os.path.realpath(util.analysis_dir)
    path = os.path.realpath(os.path.join(root, "dnshealth_%s.json" % fp))
    try:
        inside = os.path.commonpath([root, path]) == root
    except ValueError:
        inside = False
    if not inside:
        log.warning("Refusing to write a result outside %s", root)
        return None
    return path


def _write_result(result, fingerprint):
    """Write result to JSON file."""
    path = _result_path(fingerprint)
    if path is None:
        return
    try:
        with open(path, "w") as f:
            json.dump(result, f)  # No indent for speed
    except Exception as e:
        log.error("Failed to write result for %s: %s", fingerprint, e)


# === Core Functions ===
def setup(consensus=None, target=None, **kwargs):
    """Initialize scan metadata."""
    global _run_id, _status_counts, _consensus
    _run_id = time.strftime("%Y%m%d_%H%M%S")
    _status_counts = Counter()
    _consensus = consensus

    log.info("DNS Health: %s mode (%s)",
             "Host" if target else "Wildcard",
             target or ("%s -> %s" % (WILDCARD_DOMAIN, EXPECTED_IP)))
    log.info("Run ID: %s", _run_id)
    log.info("First hop: %s", FIRST_HOP or "<random>")
    log.info("Configuration: QUERY_TIMEOUT=%ds, MAX_RETRIES=%d, HARD_TIMEOUT=%ds, RETRY_DELAY=%.1fs",
             QUERY_TIMEOUT, MAX_RETRIES, HARD_TIMEOUT, RETRY_DELAY)

    if util.analysis_dir:
        os.makedirs(util.analysis_dir, exist_ok=True)
        log.info("Analysis dir: %s", util.analysis_dir)


def generate_unique_query(fingerprint, base_domain):
    """Generate unique DNS query: {uuid}.{fp_prefix}.{base_domain}"""
    return "%s.%s.%s" % (uuid.uuid4().hex, fingerprint[:8].lower(), base_domain)


def resolve_with_retry(exit_desc, domain, expected_ip=None, retries=MAX_RETRIES, first_hop=None):
    """Resolve domain through exit relay with retry logic.

    Reply 4 is retried. A TORPROTOCOL stream reason is a rejected private
    address: wrong_ip, and not retried. A DESTROY stream reason means Tor
    closed the circuit: dns_fail, and not retried.
    """
    exit_url = exiturl(exit_desc.fingerprint)
    result = _make_result(exit_desc, domain, expected_ip, first_hop=first_hop)

    for attempt in range(1, retries + 1):
        result["attempt"] = attempt
        result["error"] = None
        result["stream_reason"] = None
        sock = None
        total_start = time.time()
        status = error_msg = None
        retryable = True

        try:
            sock = torsocks.torsocket()
            sock.settimeout(QUERY_TIMEOUT)
            sock.stream_id = None
            if _stream_reasons is not None:
                sock.on_local_port = lambda port, s=sock, started=total_start: setattr(
                    s, "stream_id", _current_stream_id(port, started))
            ip = _normalize_ip(sock.resolve(domain))

            result["resolved_ip"] = ip
            result["timing"] = _make_timing(total_start)

            if expected_ip:
                if ip == expected_ip:
                    result["status"] = "success"
                    log.info("%s resolved to %s (correct)", exit_url, ip)
                else:
                    result["status"] = "wrong_ip"
                    result["error"] = "DNS Error: Expected %s, got %s" % (expected_ip, ip)
                    log.warning("%s wrong IP: %s != %s", exit_url, ip, expected_ip)
            else:
                result["status"] = "success"
                log.info("%s resolved to %s", exit_url, ip)
            return result

        except error.SOCKSv5Error as err:
            # SOCKS error - DNS was attempted but failed
            err_str = str(err)
            err_code = _parse_socks_error_code(err_str)

            # Use descriptive messages with first hop
            status = _SOCKS_ERROR_MAP.get(err_code, "socks_error")
            if err_code in _SOCKS_ERROR_MESSAGES:
                base_msg = _SOCKS_ERROR_MESSAGES[err_code]
            else:
                base_msg = "Tor Error: SOCKS - %s" % (err_str or "Unknown error")
            error_msg = _fmt_with_hop(base_msg, first_hop)
            retryable = err_code not in _NON_RETRYABLE_SOCKS_CODES

        except socket.timeout:
            status = "timeout"
            error_msg = _fmt_with_hop("DNS Error: Timeout after %ds" % QUERY_TIMEOUT, first_hop)

        except (EOFError, struct.error):
            # struct.error: truncated 2-byte port read in torsocks.resolve()
            status = "eof_error"
            error_msg = _fmt_with_hop("Tor Error: Connection closed unexpectedly", first_hop)

        except FileNotFoundError:
            # Tor SOCKS socket gone - process likely crashed
            status = "tor_connection_lost"
            error_msg = _fmt_with_hop(
                "Exitmap Error: Lost connection to Tor (socket gone) while testing exit %s" % exit_desc.fingerprint[:8],
                first_hop)

        except ConnectionRefusedError:
            # Tor not accepting connections
            status = "tor_connection_refused"
            error_msg = _fmt_with_hop(
                "Exitmap Error: Tor refused connection (may be restarting) while testing exit %s" % exit_desc.fingerprint[:8],
                first_hop)

        except HardTimeoutError:
            # Let hard timeout propagate to do_validation handler
            raise

        except Exception as err:
            status = "exception"
            error_msg = "Exitmap Error: %s" % _fmt_exception(err)
            retryable = False

        finally:
            # Ensure socket is closed even on error. Read the port first;
            # resolve() may already have closed the fd.
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

        if status is not None:
            if status == "dns_fail":
                reason = _take_stream_reason(getattr(sock, "stream_id", None), total_start)
                result["stream_reason"] = reason
                if reason == "TORPROTOCOL":
                    status = "wrong_ip"
                    retryable = False
                elif reason == "DESTROY":
                    # Every attempt uses this module process's circuit, which
                    # Tor has closed, so a new stream cannot be attached.
                    retryable = False
                if reason:
                    error_msg = _fmt_with_hop(
                        "%s (stream reason %s)" % (_SOCKS_ERROR_MESSAGES[4], reason), first_hop)
            result["timing"] = _make_timing(total_start)
            result["status"] = status
            result["error"] = error_msg
            log.warning("Attempt %d/%d: %s [%s] %s", attempt, retries, exit_url, status, error_msg)

            # Same as an unexpected public address: the exit did answer.
            if status == "wrong_ip" or not retryable:
                return result

            if attempt < retries:
                time.sleep(RETRY_DELAY)

    return result


def do_validation(exit_desc, query_domain, expected_ip, first_hop=None):
    """Perform DNS validation with hard timeout protection."""
    fp = exit_desc.fingerprint

    with _AlarmContext(HARD_TIMEOUT):
        try:
            result = resolve_with_retry(exit_desc, query_domain, expected_ip, first_hop=first_hop)
        except HardTimeoutError:
            log.error("HARD_TIMEOUT %s exceeded %ds (first_hop=%s)",
                      exiturl(fp), HARD_TIMEOUT, _fmt_first_hop(first_hop))
            # Hard timeout - we don't know where time was spent
            hard_timing = {"total_ms": HARD_TIMEOUT * 1000, "socket_ms": None, "dns_ms": None}
            result = _make_result(exit_desc, query_domain, expected_ip,
                                  status="hard_timeout",
                                  timing=hard_timing,
                                  error_msg=_fmt_with_hop("DNS Error: Hard timeout after %ds" % HARD_TIMEOUT, first_hop),
                                  attempt=MAX_RETRIES,
                                  first_hop=first_hop)
        except Exception as e:
            error_msg = "Exitmap Error: %s" % _fmt_exception(e)
            log.error("EXCEPTION %s: %s (first_hop=%s)",
                      exiturl(fp), error_msg, _fmt_first_hop(first_hop))
            result = _make_result(exit_desc, query_domain, expected_ip,
                                  status="exception", error_msg=error_msg, first_hop=first_hop)

    _status_counts[result["status"]] += 1
    _write_result(result, fp)


def probe(exit_desc, target_host, target_port, run_python_over_tor,
          run_cmd_over_tor, first_hop=None, stream_reasons=None, **kwargs):
    """Probe exit relay's DNS resolution capability."""
    global _stream_reasons
    _stream_reasons = stream_reasons
    base_domain = target_host or WILDCARD_DOMAIN
    expected_ip = None if target_host else EXPECTED_IP
    query_domain = generate_unique_query(exit_desc.fingerprint, base_domain)
    # Use passed first_hop or fall back to environment variable
    first_hop_fpr = first_hop or FIRST_HOP
    run_python_over_tor(do_validation, exit_desc, query_domain, expected_ip, first_hop_fpr)


# Default relay info when lookup fails
_UNKNOWN_RELAY = ("unknown", "unknown")

# Mapping from Tor circuit failure reasons to JSON keys and error messages
_CIRCUIT_FAILURE_MAP = {
    "TIMEOUT": ("circuit_timeout", "Tor Circuit: Construction timed out"),
    "CONNECTFAILED": ("relay_connect_failed", "Tor Circuit: Could not connect to relay"),
    "NOPATH": ("circuit_no_path", "Tor Circuit: No path available"),
    "RESOURCELIMIT": ("relay_resource_limit", "Tor Circuit: Relay at capacity"),
    "HIBERNATING": ("relay_hibernating", "Tor Circuit: Relay is hibernating"),
    "DESTROYED": ("circuit_destroyed", "Tor Circuit: Circuit was closed"),
    "FINISHED": ("circuit_finished", "Tor Circuit: Circuit finished normally"),
    "OR_CONN_CLOSED": ("relay_connection_closed", "Tor Circuit: Connection to relay closed"),
    "CHANNEL_CLOSED": ("channel_closed", "Tor Circuit: Relay channel closed unexpectedly"),
    "IOERROR": ("io_error", "Tor Circuit: I/O error on connection"),
    "TORPROTOCOL": ("tor_protocol_error", "Tor Circuit: Protocol violation"),
    "INTERNAL": ("tor_internal_error", "Tor Circuit: Internal error"),
    "REQUESTED": ("circuit_requested", "Tor Circuit: Circuit close requested"),
    "NOSUCHSERVICE": ("no_such_service", "Tor Circuit: Hidden service not found"),
    "MEASUREMENT_EXPIRED": ("measurement_expired", "Tor Circuit: Measurement expired"),
    "GUARD_LIMIT_REACHED": ("guard_limit", "Tor Circuit: Guard circuit limit reached"),
}


def _get_circuit_failure_info(info):
    """Map stats circuit failure metadata into (reason_key, error_msg, tor_reason)."""
    raw_reason = str(info.get("tor_reason") or info.get("reason") or "UNKNOWN")
    if "reason_key" in info and "error" in info:
        return info["reason_key"], info["error"], raw_reason
    reason_upper = raw_reason.upper()
    if reason_upper.startswith("CREATION_FAILED"):
        detail = info.get("error")
        if detail is None and "(" in raw_reason and raw_reason.endswith(")"):
            detail = raw_reason.split("(", 1)[1][:-1]
        return (
            "circuit_creation_failed",
            "Tor Circuit: Failed to create circuit (%s)" % (detail or ""),
            "CREATION_FAILED",
        )
    if reason_upper in _CIRCUIT_FAILURE_MAP:
        reason_key, error_msg = _CIRCUIT_FAILURE_MAP[reason_upper]
        return reason_key, error_msg, reason_upper
    return (
        "circuit_failed",
        "Tor Circuit: Unknown failure (%s)" % raw_reason,
        raw_reason,
    )


def _get_relay_info(controller, fingerprint):
    """Look up relay (nickname, address) from controller or cached consensus."""
    if not fingerprint:
        return _UNKNOWN_RELAY
    if controller:
        try:
            desc = controller.get_server_descriptor(relay=fingerprint)
            if desc:
                return (getattr(desc, "nickname", None) or "unknown",
                        getattr(desc, "address", None) or "unknown")
        except Exception:
            pass  # Relay offline or controller closing
    if _consensus and fingerprint in _consensus:
        desc = _consensus[fingerprint]
        return (getattr(desc, "nickname", None) or "unknown",
                getattr(desc, "address", None) or "unknown")
    return _UNKNOWN_RELAY


def _write_circuit_failures(stats, controller=None):
    """Write circuit failure data to JSON files for aggregation."""
    if not util.analysis_dir or not stats:
        return 0

    failed_relays = (
        stats.get_failed_circuit_relays()
        if hasattr(stats, "get_failed_circuit_relays")
        else dict(getattr(stats, "failed_circuit_relays", {}))
    )

    resolved, extra_unresolved = [], []
    for fp, info in failed_relays.items():
        if str(fp).startswith("UNRESOLVED_"):
            extra_unresolved.append((fp, info))
        else:
            resolved.append((fp, info))
    # Failed circuits which Statistics could not assign to an exit relay.
    # (Exact if dnshealth is the only module of the run: the counters add up
    # over all modules, while there is one entry per exit relay.)
    unresolved_count = max(0, stats.failed_circuits - len(resolved))

    now = time.time()
    scan_stats = {
        "total_circuits": stats.total_circuits,
        "successful_circuits": stats.successful_circuits,
        "failed_circuits": stats.failed_circuits,
        "resolved_failures": len(resolved),
        "unresolved_failures": unresolved_count,
        "run_id": _run_id,
        "timestamp": now,
    }
    try:
        with open(os.path.join(util.analysis_dir, "scan_stats.json"), "w") as f:
            json.dump(scan_stats, f)
        log.info("Scan stats: %d total, %d successful, %d failed",
                 stats.total_circuits, stats.successful_circuits, stats.failed_circuits)
    except Exception as e:
        log.error("Failed to write scan stats: %s", e)

    if not resolved:
        log.debug("No circuit failure fingerprints captured")
        return stats.failed_circuits

    # Build failure entries with relay lookups
    failures = []
    for fp, info in resolved:
        nickname, address = _get_relay_info(controller, fp)
        first_hop_fp = info.get("first_hop")
        fh_nick, fh_addr = _get_relay_info(controller, first_hop_fp)
        reason_key, error_msg, tor_reason = _get_circuit_failure_info(info)
        failures.append({
            "exit_fingerprint": fp, "exit_nickname": nickname, "exit_address": address,
            "tor_metrics_url": TOR_METRICS_URL.format(fp),
            "status": "relay_unreachable", "circuit_reason": reason_key,
            "error": error_msg, "tor_reason": tor_reason,
            "timestamp": info.get("timestamp", now), "run_id": _run_id,
            "first_hop": first_hop_fp, "first_hop_nickname": fh_nick, "first_hop_address": fh_addr,
            "query_domain": None, "expected_ip": None, "resolved_ip": None,
            "timing": None, "mode": None, "attempt": None,
        })

    if unresolved_count:
        log.warning("Skipped %d unresolved circuit failures (no fingerprint)", unresolved_count)

    try:
        with open(os.path.join(util.analysis_dir, "circuit_failures.json"), "w") as f:
            json.dump(failures, f)
        log.info("Wrote %d circuit failures to circuit_failures.json", len(failures))
    except Exception as e:
        log.error("Failed to write circuit failures: %s", e)

    return stats.failed_circuits


def _write_terminated_relays(relays, controller=None):
    """Write terminated relays as timeout errors when no probe result file exists."""
    if not util.analysis_dir or not relays:
        return 0
    now = time.time()
    written = 0
    for fp in relays:
        out_path = _result_path(fp)
        if out_path is None or os.path.exists(out_path):
            continue
        fp = str(fp).strip().upper()
        nickname, address = _get_relay_info(controller, fp)
        _write_result({
            "exit_fingerprint": fp, "exit_nickname": nickname, "exit_address": address,
            "status": "timeout", "run_id": _run_id, "timestamp": now,
            "error": "Exitmap Error: Probe terminated during shutdown grace timeout",
            "tor_metrics_url": TOR_METRICS_URL.format(fp),
            "query_domain": None, "expected_ip": None, "resolved_ip": None,
            "timing": None, "mode": None, "first_hop": None, "attempt": None,
        }, fp)
        written += 1
    return written


# Why a requested relay produced no DNS result and no circuit failure.
_NOT_TESTED_REASONS = {
    "bad_exit": "Not tested: BadExit",
    "not_in_consensus": "Not tested: not in this consensus",
    "no_descriptor": "Not tested: no descriptor",
    "no_result": "Not tested: no result recorded",
}


def _write_not_tested_rows(stats, controller, skipped, selected, missing_descriptors):
    """One ``not_tested`` file per targeted relay that has no result yet.

    ``skipped`` is ``{fingerprint: reason}`` from get_exits(). ``selected``
    relays with no file are ``no_descriptor`` or ``no_result``. Circuit
    failures already have their own row and are left alone.
    """
    if not util.analysis_dir:
        return 0
    failed = set()
    if stats:
        failed_relays = (
            stats.get_failed_circuit_relays()
            if hasattr(stats, "get_failed_circuit_relays")
            else dict(getattr(stats, "failed_circuit_relays", {}))
        )
        failed = {str(fp).strip().upper() for fp in failed_relays
                  if not str(fp).startswith("UNRESOLVED_")}
    missing = {str(fp).strip().upper() for fp in (missing_descriptors or ())}
    pending = list((skipped or {}).items())
    pending.extend(
        (fp, "no_descriptor" if str(fp).strip().upper() in missing else "no_result")
        for fp in (selected or ())
    )
    written = 0
    seen = set()
    for fp, reason in pending:
        fp = (fp or "").strip().upper()
        if not fp or fp in seen or fp in failed:
            continue
        seen.add(fp)
        path = _result_path(fp)
        if path is None or os.path.exists(path):
            continue
        if reason not in _NOT_TESTED_REASONS:
            reason = "no_result"
        nickname, address = _get_relay_info(controller, fp)
        _write_result({
            "exit_fingerprint": fp, "exit_nickname": nickname, "exit_address": address,
            "status": "not_tested", "not_tested_reason": reason,
            "error": _NOT_TESTED_REASONS[reason], "run_id": _run_id,
            "timestamp": time.time(), "tor_metrics_url": TOR_METRICS_URL.format(fp),
            "query_domain": None, "expected_ip": None, "resolved_ip": None,
            "timing": None, "mode": None, "first_hop": None, "attempt": None,
        }, fp)
        written += 1
    if written:
        log.info("Wrote %d not-tested relays", written)
    return written


def _collect_status_counts():
    """Collect probe status counts from analysis_dir when worker subprocesses ran."""
    counts = Counter()
    if not util.analysis_dir or not os.path.isdir(util.analysis_dir):
        return counts
    for name in os.listdir(util.analysis_dir):
        if not _RESULT_FILE_RE.match(name):
            continue
        try:
            with open(os.path.join(util.analysis_dir, name)) as f:
                data = json.load(f)
            status = data.get("status")
            if status:
                counts[status] += 1
        except Exception:
            pass
    return counts


def teardown(stats=None, controller=None, terminated_relays=None, **kwargs):
    """Called after all probes complete."""
    circuit_failures = _write_circuit_failures(stats, controller) if stats else 0
    terminated = _write_terminated_relays(terminated_relays, controller)
    not_tested = _write_not_tested_rows(
        stats, controller,
        kwargs.get("skipped_exits"),
        kwargs.get("selected_exits"),
        kwargs.get("missing_descriptors"),
    )

    disk_counts = _collect_status_counts()
    if disk_counts:
        counts = disk_counts
    else:
        counts = Counter(_status_counts)
        if terminated:
            counts["timeout"] = counts.get("timeout", 0) + terminated
        if not_tested:
            counts["not_tested"] = counts.get("not_tested", 0) + not_tested

    total, success = sum(counts.values()), counts.get("success", 0)
    log.info("=" * 60)
    log.info("DNS HEALTH SCAN COMPLETE | %s | %d total | %d success (%.1f%%)",
             _run_id, total, success, (success / total * 100) if total else 0)
    log.info("Breakdown: %s", dict(counts))
    if circuit_failures:
        log.info("Circuit failures: %d", circuit_failures)
    if terminated:
        log.info("Terminated during retry: %d", terminated)
    if not_tested:
        log.info("Not tested: %d", not_tested)
    if util.analysis_dir:
        log.info("Results: %s", util.analysis_dir)
    log.info("=" * 60)


if __name__ == "__main__":
    log.critical("Module can only be run via exitmap, not standalone.")
