# Go Native Fuzz Seed Corpus Format

Go stores fuzz corpus entries under `testdata/fuzz/<FuzzFuncName>/<name>`:

```text
go test fuzz v1
[]byte("hello")
```

For multiple parameters, put one Go literal per line matching the `f.Fuzz` signature order:

```text
go test fuzz v1
string("header")
int64(42)
```

## Rules
- Keep seeds minimal and representative (empty input, valid boundary input, malformed input).
- Never embed secrets, absolute paths, or huge binary blobs in seed files.
- `f.Add(...)` calls inside `FuzzTarget` double as regression corpus entries executed by `go test ./...`.
