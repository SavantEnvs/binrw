//! binrw::io::BufReader: read, read_exact, read_to_end, fill_buf,
//! seek and seek_invalidate consistency against a Cursor oracle.
#![no_main]
use binrw::io::{BufReader, Cursor, Read, Seek, SeekFrom};
use libfuzzer_sys::fuzz_target;
use std::io::BufRead;

fn check(data: &[u8]) {
    // Byte 0: buffer capacity, byte 1: content length, rest: op script.
    let Some((&cap, rest)) = data.split_first() else {
        return;
    };
    let Some((&len, script)) = rest.split_first() else {
        return;
    };
    let len = (len as usize).min(script.len());
    let (content, ops) = script.split_at(len);
    let mut oracle = Cursor::new(content.to_vec());
    let mut subject = BufReader::with_capacity(cap as usize % 16 + 1, Cursor::new(content.to_vec()));

    for op in ops.chunks(2) {
        let n = *op.get(1).unwrap_or(&0) as usize;
        // Whether the cached position may be compared after this op.
        let mut compare_pos = true;
        match op[0] % 8 {
            0 => {
                // read() may be short; see seek.rs for the prefix model.
                let start = oracle.position();
                let mut x = vec![0u8; n];
                let mut y = vec![0u8; n];
                let rx = oracle.read(&mut x).unwrap();
                let ry = subject.read(&mut y).unwrap();
                assert!(ry <= rx);
                assert!(rx == 0 || ry > 0 || n == 0);
                assert_eq!(x[..ry], y[..ry]);
                oracle.set_position(start + ry as u64);
            }
            1 => {
                let p = SeekFrom::Start(n as u64);
                let x = oracle.seek(p).unwrap();
                let y = subject.seek_invalidate(p).unwrap();
                assert_eq!(x, y);
            }
            2 => {
                let mut x = Vec::new();
                let mut y = Vec::new();
                oracle.read_to_end(&mut x).unwrap();
                subject.read_to_end(&mut y).unwrap();
                assert_eq!(x, y);
            }
            3 => {
                let mut x = vec![0u8; n];
                let mut y = vec![0u8; n];
                let ex = oracle.read_exact(&mut x).is_ok();
                let ey = subject.read_exact(&mut y).is_ok();
                assert_eq!(ex, ey);
                if ex {
                    assert_eq!(x, y);
                } else {
                    // `Read::read_exact` documents that after an error it is
                    // unspecified how much was consumed, so the position is
                    // not comparable: resynchronise the subject to the oracle.
                    subject
                        .seek_invalidate(SeekFrom::Start(oracle.position()))
                        .unwrap();
                }
            }
            4 => {
                // Seek relative to the current position or the end, through
                // the buffer-preserving `Seek` implementation.
                let rel = n as i64 - 0x60;
                let p = if op[0] & 8 == 0 {
                    SeekFrom::Current(rel)
                } else {
                    SeekFrom::End(rel)
                };
                assert_eq!(oracle.seek(p).ok(), subject.seek(p).ok(), "seek {p:?}");
            }
            5 => {
                // fill_buf() returns a non-empty prefix of the remaining
                // data unless at EOF. consume() is deliberately not called:
                // binrw's BufRead::consume does not advance the cached
                // position (see mayhem/known-findings/bufreader-consume).
                let start = oracle.position() as usize;
                let rest = content.get(start..).unwrap_or(&[]);
                let buf = subject.fill_buf().unwrap();
                assert_eq!(buf.is_empty(), rest.is_empty());
                assert!(buf.len() <= rest.len());
                assert_eq!(buf, &rest[..buf.len()]);
            }
            6 => {
                // buffer() must be a prefix of what is left and fit capacity.
                let start = oracle.position() as usize;
                let rest = content.get(start..).unwrap_or(&[]);
                let buf = subject.buffer();
                assert!(buf.len() <= rest.len());
                assert_eq!(buf, &rest[..buf.len()]);
                compare_pos = false;
            }
            _ => {
                let mut x = String::new();
                let mut y = String::new();
                let ex = oracle.read_to_string(&mut x).is_ok();
                let ey = subject.read_to_string(&mut y).is_ok();
                assert_eq!(ex, ey);
                if ex {
                    assert_eq!(x, y);
                } else {
                    // Invalid UTF-8: consumption is unspecified (see above).
                    subject
                        .seek_invalidate(SeekFrom::Start(oracle.position()))
                        .unwrap();
                }
            }
        }
        if compare_pos {
            assert_eq!(
                oracle.stream_position().unwrap(),
                subject.stream_position().unwrap(),
                "stream_position"
            );
        }
        assert!(subject.buffer().len() <= subject.capacity());
    }
}

fuzz_target!(|data: &[u8]| check(data));
