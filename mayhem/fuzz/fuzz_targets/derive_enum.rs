//! #[derive(BinRead)] enums: magic variants, pre_assert, return_all_errors, repr.
#![no_main]
use binrw::{io::Cursor, BinRead, Endian};
use libfuzzer_sys::fuzz_target;

#[derive(BinRead, Debug)]
#[br(repr = u8)]
enum Kind {
    A = 1,
    B = 2,
    C = 7,
}

#[derive(BinRead, Debug)]
#[br(little)]
enum Msg {
    #[br(magic = 0x10u8)]
    Num(u32),
    #[br(magic = 0x20u8)]
    Text {
        len: u8,
        #[br(count = len)]
        bytes: Vec<u8>,
    },
    #[br(magic = 0x30u8)]
    Kinded(Kind, #[br(assert(self_1 != 0))] u8),
    #[br(pre_assert(false))]
    Never,
    Fallback(u8, u8),
}

#[derive(BinRead, Debug)]
#[br(return_all_errors, big)]
enum Strict {
    #[br(magic = 1u16)]
    One(u16),
    #[br(magic = 2u16)]
    Two(#[br(assert(self_0 < 100))] u8),
}

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    match Msg::read_options(&mut c, Endian::Big, ()) {
        Ok(m) => {
            let _ = format!("{m:?}");
        }
        Err(e) => {
            let _ = format!("{e} {e:?}");
        }
    }
    let mut c = Cursor::new(data);
    match Strict::read(&mut c) {
        Ok(m) => {
            let _ = format!("{m:?}");
        }
        Err(e) => {
            let _ = format!("{e} {e:?}");
        }
    }
});
