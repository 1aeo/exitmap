Values from the config file are strings. argparse converts string defaults
with the option's `type`, but `store_true` options have none, so
`bad_exits = false` becomes the true string `"false"`:

```
$ printf '[Defaults]\nbad_exits = false\n' > /tmp/exitmaprc
$ python3 -c 'import sys; sys.path.insert(0, "src/"); import exitmap
sys.argv = ["exitmap", "-f", "/tmp/exitmaprc", "checktest"]
print(repr(exitmap.parse_cmd_args().bad_exits))'
'false'
```

With that value exitmap scans bad exits only.

Fix: convert the values of boolean options with `getboolean()`. The option's
default tells whether it is boolean, so the config defaults are now applied
once, after all arguments were added (the earlier `set_defaults()` call was
redundant). A value which is not a boolean is now an error
(`exitmap: error: bad_exits in <path of the config file>: Not a boolean:
maybe`); so far it silently counted as true, and an empty value as false.
