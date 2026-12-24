# LibFuzzer + Swift Basics

## Entrypoint signature

```swift
@_cdecl("LLVMFuzzerTestOneInput")
public func LLVMFuzzerTestOneInput(_ data: UnsafePointer<UInt8>, _ size: Int) -> CInt {
    return 0
}
```

## Guard size before using the buffer

Always check `size > 0` before constructing a buffer or `Data`:

```swift
guard size > 0 else { return 0 }

let buffer = UnsafeBufferPointer(start: data, count: size)
// or
let bytes = Data(bytes: data, count: size)
```

## Decode UTF-8 safely

```swift
if let input = String(bytes: buffer, encoding: .utf8) {
    // use decoded string
}
```

## Error handling

Handle narrow `Error` cases explicitly; never leave an empty `catch {}`.
