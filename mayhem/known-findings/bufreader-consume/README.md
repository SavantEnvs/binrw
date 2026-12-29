# `binrw::io::BufReader` ignores `BufRead::consume` in its cached position

`BufReader::consume` (`binrw/src/io/bufreader.rs`, `impl BufRead`) forwards to the inner
`std::io::BufReader` but does not advance the cached `pos`, so `stream_position()` and every later
relative `seek` are wrong after `fill_buf` + `consume`:

```rust
let mut r = binrw::io::BufReader::new(Cursor::new(vec![1u8, 2, 3, 4]));
r.stream_position()?;            // 0, caches the position
r.fill_buf()?; r.consume(2);
r.stream_position()?;            // 0, should be 2
r.read(&mut [0u8; 1])?;          // reads byte 3
r.stream_position()?;            // 1, should be 3
```

The `bufreader` target leaves `consume` out so the rest of the type stays fuzzable.
