//! binrw::strings and binrw::helpers.
#![no_main]
use binrw::{
    io::Cursor,
    strings::{NullString, NullWideString},
    BinRead, Endian,
};
use libfuzzer_sys::fuzz_target;

#[derive(BinRead, Debug)]
struct Doc {
    s: NullString,
    w: NullWideString,
    #[br(parse_with = binrw::helpers::read_u24)]
    u24: u32,
    n: u8,
    #[br(parse_with = binrw::helpers::count(n as usize))]
    counted: Vec<u16>,
    #[br(parse_with = binrw::helpers::until(|v: &u8| *v == 0))]
    until0: Vec<u8>,
    #[br(parse_with = binrw::helpers::until_exclusive(|v: &u8| *v == 0xff))]
    until_ff: Vec<u8>,
    #[br(parse_with = binrw::helpers::until_eof)]
    rest: Vec<u32>,
}

fuzz_target!(|data: &[u8]| {
    for endian in [Endian::Little, Endian::Big] {
        let mut c = Cursor::new(data);
        match Doc::read_options(&mut c, endian, ()) {
            Ok(d) => {
                let _ = format!("{d:?} {} {}", d.s, d.w);
            }
            Err(e) => {
                let _ = format!("{e}");
            }
        }
    }
});
