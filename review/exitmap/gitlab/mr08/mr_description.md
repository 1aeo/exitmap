`get_exits()` only filters by the requested exit relays if the given list contains at least one fingerprint. When the file passed with `-E/--exit-file` is empty, exitmap thus scans all exit relays instead of none.

Skip this filter only if `requested_exits` is `None`, as documented.

Closes #72.
