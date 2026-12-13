use h264_reader::nal::sps::SeqParameterSet;
use h264_reader::rbsp::{BitReader, ByteReader};

/// Width and height in pixels of the picture described by an SPS NAL unit
/// (the whole NAL unit, starting at its 1-byte header), after cropping.
pub fn dims(sps_nal: &[u8]) -> Option<(u32, u32)> {
    if sps_nal.len() < 2 {
        return None;
    }
    let r = BitReader::new(ByteReader::skipping_h264_header(std::io::Cursor::new(
        sps_nal,
    )));
    SeqParameterSet::from_bits(r)
        .ok()?
        .pixel_dimensions()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bits::sps_baseline;

    #[test]
    fn baseline_dims() {
        // 11x9 macroblocks = 176x144, crop 1,1,0,0 (crop units 2 -> 4px off width)
        let sps = sps_baseline(11, 9, (1, 1, 0, 0));
        assert_eq!(dims(&sps), Some((172, 144)));
        // 120x68 mbs = 1920x1088; crop l/r 8 -> 32 px, top/bottom 16 -> 32 px
        let sps2 = sps_baseline(120, 68, (8, 8, 16, 0));
        assert_eq!(dims(&sps2), Some((1920 - 32, 1088 - 32)));
        // no crop at all
        let sps3 = sps_baseline(4, 4, (0, 0, 0, 0));
        assert_eq!(dims(&sps3), Some((64, 64)));
    }

    #[test]
    fn garbage_is_not_an_sps() {
        assert!(dims(&[0x67]).is_none());
        assert!(dims(&[0x00, 0x00]).is_none());
    }
}
