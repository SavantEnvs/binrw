//! binrw::io::TakeSeek and NoSeek over a Cursor.
#![no_main]
use binrw::io::{Cursor, NoSeek, Read, Seek, SeekFrom, TakeSeekExt};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&limit, rest)) = data.split_first() else {
        return;
    };
    let Some((&len, script)) = rest.split_first() else {
        return;
    };
    let len = (len as usize).min(script.len());
    let (content, ops) = script.split_at(len);
    let mut take = Cursor::new(content.to_vec()).take_seek(limit as u64);
    let mut noseek = NoSeek::new(Cursor::new(content.to_vec()));
    let mut consumed = 0usize;

    for op in ops.chunks(3) {
        let a = *op.get(1).unwrap_or(&0) as i64;
        let b = *op.get(2).unwrap_or(&0) as i64;
        let arg = (a << 8 | b) - 0x80;
        match op[0] % 5 {
            0 => {
                let _ = take.seek(SeekFrom::Start(arg.unsigned_abs()));
            }
            1 => {
                let _ = take.seek(SeekFrom::Current(arg));
            }
            2 => {
                let _ = take.seek(SeekFrom::End(arg));
            }
            3 => {
                let mut buf = vec![0u8; (a as usize) % 32];
                let n = take.read(&mut buf).unwrap();
                // A TakeSeek never reads past its limit.
                if let Ok(pos) = take.stream_position() {
                    assert!(pos <= limit as u64 || n == 0, "pos {pos} limit {limit}");
                }
            }
            _ => {
                let mut buf = vec![0u8; (a as usize) % 32];
                let n = noseek.read(&mut buf).unwrap();
                assert_eq!(buf[..n], content[consumed..consumed + n]);
                consumed += n;
                // NoSeek reports its running position.
                assert_eq!(noseek.stream_position().unwrap(), consumed as u64);
            }
        }
    }
});
