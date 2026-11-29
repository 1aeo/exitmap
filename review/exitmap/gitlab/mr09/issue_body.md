Requested exit fingerprints are compared as given to the uppercase
fingerprints from the consensus, so `exitmap -e <lowercase fingerprint> ...`
ends with "No exit relays meet basic filter conditions" and "Exit selection
yielded 0 exits". Worse, lowercase lines in an exit file which also contains
uppercase fingerprints are skipped without any message. `-i/--first-hop`
already accepts lowercase, since `util.relay_in_consensus()` converts it.

Fix: convert the given fingerprints to uppercase (2 lines).
