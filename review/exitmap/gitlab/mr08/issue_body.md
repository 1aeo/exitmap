`relayselector.get_exits()` skips the `requested_exits` filter when the list
is empty instead of only when it is `None` (which is what its docstring says).
`select_exits()` passes `[]` for an empty file, so instead of scanning nothing
exitmap builds circuits to every exit relay.

```python
>>> import sys; sys.path.insert(0, "src/")
>>> import relayselector
>>> len(relayselector.get_exits("test/data", requested_exits=[]))
2290
```

Fix: test for `None` (2 lines).
