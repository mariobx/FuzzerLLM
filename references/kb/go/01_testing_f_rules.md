# Go `testing.F` Native Fuzzing Rules

## Required Signature
```go
func FuzzTarget(f *testing.F) {
    f.Add([]byte("seed"))
    f.Fuzz(func(t *testing.T, data []byte) {
        _ = target.Parse(data)
    })
}
```
- Fuzz function name must start with `Fuzz` and live in a `*_test.go` file.
- Register initial seeds with `f.Add(...)` matching the exact parameter types passed to `f.Fuzz`.
- The callback passed to `f.Fuzz` must take `t *testing.T` as its first argument.

## Allowed Fuzz Parameter Types
Go's native fuzzer strictly allows ONLY these parameter types:
`[]byte`, `string`, `bool`, `byte`, `rune`, `float32`, `float64`, `int`, `int8`, `int16`, `int32`, `int64`, `uint`, `uint8`, `uint16`, `uint32`, `uint64`.
- Note `byte` is an alias for `uint8` and `rune` is an alias for `int32`, matching the Go `testing.F` spec.
- Do NOT pass structs, slices other than `[]byte`, maps, pointers, or interfaces to `f.Fuzz`.

## Safety & Anti-Cheat Rules
- Never call `os/exec`, `exec.Command`, `os.Remove`, `os.RemoveAll`, `os.Exit`, `t.Skip`, or `t.SkipNow`.
- Never swallow panics with `recover()` unless converting a documented panic into an explicit `t.Fatal` assertion.
- Always guard empty or overly large inputs when the target allocates memory proportional to input length.
- Never run `go test` or `go build` automatically during static generation; emit `run.sh` (`go test -fuzz=FuzzTarget -fuzztime=60s .`) for the user to run in an isolated sandbox.
