The fingerprints of the requested exit relays are compared as given to the uppercase fingerprints from the consensus. An exit relay whose fingerprint is passed in lowercase is therefore never selected. It is silently skipped or, if no other exit relay was requested, exitmap gives up with "Exit selection yielded 0 exits".

Convert the given fingerprints to uppercase, as `relay_in_consensus()` already does for the first hop.

Closes #73.
