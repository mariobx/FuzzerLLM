# OSS-Fuzz Swift Rules

## Builder / harness

- `language: swift`
- `FROM gcr.io/oss-fuzz-base/base-builder-swift`
- `precompile_swift`
- `swift build -c release $SWIFTFLAGS`
- Copy the built binary to `$OUT/<target>`.

## Package.swift

Use an executable target with dependencies:

```swift
.executableTarget(name: ..., dependencies: [...])
```

## Inputs

- Corpus: `$OUT/<target>_seed_corpus.zip`
- Dictionary: `$OUT/<target>.dict`
