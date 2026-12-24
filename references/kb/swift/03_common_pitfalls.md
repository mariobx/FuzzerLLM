# Common Pitfalls (Swift Fuzzing)

## Forbidden

- Force unwraps (`!`)
- `try!`
- `fatalError()`
- `preconditionFailure()`
- `exit()`
- `Process()`
- `FileManager.default.removeItem`
- `sleep()`

## Buffer safety

- Bound `size` before decoding or allocating buffers.
- Avoid `String(cString:)` on raw non-null-terminated buffers.
