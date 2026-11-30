All values read from the configuration file are strings. argparse converts them using the type of the respective option, but options like `-b/--bad-exits` do not have one. `bad_exits = false` in `~/.exitmaprc` thus results in the non-empty, i.e. true, string `"false"`, and exitmap only scans bad exits.

Convert the values of boolean options with `getboolean()` and exit with an error message if a value is not a boolean. For that we need to know the default value of an option, so only set the defaults from the configuration file after all arguments are added. Setting them before as well was redundant anyway.

Closes #74.
