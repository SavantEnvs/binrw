//! binrw::io::BufReader seek/read behaviour against a std Cursor oracle.
#![no_main]
use binrw::io::{BufReader, Cursor, Read, Seek, SeekFrom};
use libfuzzer_sys::fuzz_target;

fn check(data: &[u8]) {
    // First byte: data length; remaining bytes: a script of operations.
    let Some((&len, script)) = data.split_first() else {
        return;
    };
    let len = (len as usize).min(script.len());
    let (content, ops) = script.split_at(len);
    let mut oracle = Cursor::new(content.to_vec());
    let mut subject = BufReader::with_capacity(8, Cursor::new(content.to_vec()));

    for op in ops.chunks(3) {
        let kind = op[0] % 4;
        let a = *op.get(1).unwrap_or(&0) as i64;
        let b = *op.get(2).unwrap_or(&0) as i64;
        let arg = (a << 8 | b) - 0x80;
        match kind {
            0 | 1 => {
                let pos = match kind {
                    0 => SeekFrom::Start(arg.unsigned_abs()),
                    _ => SeekFrom::Current(arg),
                };
                let x = oracle.seek(pos).ok();
                let y = subject.seek(pos).ok();
                assert_eq!(x, y, "seek {pos:?}");
            }
            2 => {
                let pos = SeekFrom::End(arg);
                let x = oracle.seek(pos).ok();
                let y = subject.seek(pos).ok();
                assert_eq!(x, y, "seek {pos:?}");
            }
            _ => {
                // `Read::read` may return fewer bytes than requested (and
                // `std::io::BufReader` returns at most what it has buffered),
                // so the oracle is a prefix model: the subject must return a
                // non-empty prefix of what the Cursor has left, whenever the
                // Cursor has anything left. The oracle then advances by
                // exactly the bytes the subject consumed.
                let n = (a as usize) % 24;
                let start = oracle.position();
                let mut x = vec![0u8; n];
                let mut y = vec![0u8; n];
                let rx = oracle.read(&mut x).unwrap();
                let ry = subject.read(&mut y).unwrap();
                assert!(ry <= rx, "read returned more than the stream holds");
                assert!(rx == 0 || ry > 0, "read returned 0 with data left");
                assert_eq!(x[..ry], y[..ry]);
                oracle.set_position(start + ry as u64);
            }
        }
        assert_eq!(
            oracle.stream_position().ok(),
            subject.stream_position().ok(),
            "stream_position"
        );
    }
}

fuzz_target!(|data: &[u8]| check(data));
