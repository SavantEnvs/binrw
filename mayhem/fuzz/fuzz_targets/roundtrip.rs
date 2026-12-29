//! Read with derive(BinRead), write with derive(BinWrite), re-read and compare.
#![no_main]
use binrw::{io::Cursor, BinRead, BinWrite, Endian};
use libfuzzer_sys::fuzz_target;

#[binrw::binrw]
#[derive(Debug, PartialEq)]
#[br(magic = b"RT")]
#[bw(magic = b"RT")]
struct Rec {
    a: u8,
    b: i32,
    #[br(temp)]
    #[bw(calc = items.len() as u8)]
    n: u8,
    #[br(count = n)]
    items: Vec<(u16, u8)>,
    pair: [u8; 2],
}

fuzz_target!(|data: &[u8]| {
    for endian in [Endian::Little, Endian::Big] {
        let mut c = Cursor::new(data);
        let Ok(rec) = Rec::read_options(&mut c, endian, ()) else {
            continue;
        };
        let mut out = Cursor::new(Vec::new());
        rec.write_options(&mut out, endian, ()).unwrap();
        let bytes = out.into_inner();
        let again = Rec::read_options(&mut Cursor::new(&bytes), endian, ()).unwrap();
        assert_eq!(rec, again);
    }
});
