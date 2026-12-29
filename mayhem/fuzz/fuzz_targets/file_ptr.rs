//! FilePtr / pos_value / seek_before / restore_position / offset.
#![no_main]
use binrw::{
    file_ptr::{FilePtr16, FilePtr32},
    io::Cursor,
    strings::NullString,
    BinRead, Endian, PosValue,
};
use libfuzzer_sys::fuzz_target;

#[derive(BinRead, Debug)]
struct Entry {
    #[br(offset = 2, args { inner: binrw::args! { count: 4 } })]
    blob: FilePtr32<Vec<u8>>,
    #[br(offset = 2)]
    name: FilePtr16<NullString>,
}

#[derive(BinRead, Debug)]
#[br(little)]
struct Table {
    pos: PosValue<u8>,
    count: u8,
    #[br(count = count)]
    entries: Vec<Entry>,
    #[br(seek_before = std::io::SeekFrom::Start(0), restore_position)]
    first: u8,
}

fuzz_target!(|data: &[u8]| {
    for endian in [Endian::Little, Endian::Big] {
        let mut c = Cursor::new(data);
        match Table::read_options(&mut c, endian, ()) {
            Ok(t) => {
                let _ = format!("{t:?}");
            }
            Err(e) => {
                let _ = format!("{e:?}");
            }
        }
    }
});
