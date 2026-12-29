//! #[derive(BinRead)] structs: count, args, if, magic, assert, map, parse_with.
#![no_main]
use binrw::{io::Cursor, BinRead, Endian};
use libfuzzer_sys::fuzz_target;

#[derive(BinRead, Debug)]
struct Inner {
    id: u16,
    #[br(assert(flag <= 2, "bad flag {}", flag))]
    flag: u8,
    #[br(if(flag == 1), default)]
    extra: Option<u32>,
}

#[binrw::binread]
#[derive(Debug)]
#[br(magic = b"BNRW")]
struct Root {
    version: u8,
    #[br(map = |x: u8| x as u32 * 2)]
    doubled: u32,
    n: u8,
    #[br(count = n)]
    items: Vec<Inner>,
    #[br(temp)]
    m: u8,
    #[br(count = m)]
    raw: Vec<u8>,
    arr: [u16; 3],
    pair: (u8, i16),
    #[br(parse_with = binrw::helpers::until_eof)]
    tail: Vec<u8>,
}

fuzz_target!(|data: &[u8]| {
    for endian in [Endian::Little, Endian::Big] {
        let mut c = Cursor::new(data);
        match Root::read_options(&mut c, endian, ()) {
            Ok(r) => {
                assert_eq!(r.doubled % 2, 0);
                let _ = format!("{r:?}");
            }
            Err(e) => {
                let _ = format!("{e} {e:?}");
            }
        }
    }
});
