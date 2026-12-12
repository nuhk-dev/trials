package main

import "errors"

// bitReader reads bits from an RBSP buffer (emulation bytes already removed).
type bitReader struct {
	b   []byte
	pos int
}

func (r *bitReader) u1() (uint64, error) {
	i := r.pos >> 3
	if i >= len(r.b) {
		return 0, errors.New("sps: out of bits")
	}
	v := uint64(r.b[i]>>uint(7-(r.pos&7))) & 1
	r.pos++
	return v, nil
}

func (r *bitReader) u(n int) (uint64, error) {
	var v uint64
	for i := 0; i < n; i++ {
		b, err := r.u1()
		if err != nil {
			return 0, err
		}
		v = v<<1 | b
	}
	return v, nil
}

func (r *bitReader) ue() (uint64, error) {
	lz := 0
	for {
		b, err := r.u1()
		if err != nil {
			return 0, err
		}
		if b == 1 {
			break
		}
		lz++
		if lz > 31 {
			return 0, errors.New("sps: ue too large")
		}
	}
	if lz == 0 {
		return 0, nil
	}
	v, err := r.u(lz)
	if err != nil {
		return 0, err
	}
	return (1 << uint(lz)) - 1 + v, nil
}

func (r *bitReader) se() (int64, error) {
	v, err := r.ue()
	if err != nil {
		return 0, err
	}
	if v&1 == 1 {
		return int64((v + 1) / 2), nil
	}
	return -int64(v / 2), nil
}

func (r *bitReader) scalingList(size int) error {
	last, next := int64(8), int64(8)
	for i := 0; i < size; i++ {
		if next != 0 {
			d, err := r.se()
			if err != nil {
				return err
			}
			next = (last + d + 256) % 256
		}
		last = next
		if next == 0 {
			last = 8
		}
	}
	return nil
}

// parseSPSSize returns width and height in pixels after cropping, for an SPS NAL unit.
func parseSPSSize(nal []byte) (int, int, bool) {
	if len(nal) < 4 || nal[0]&0x1f != 7 {
		return 0, 0, false
	}
	// RBSP = SPS payload with emulation-prevention bytes removed.
	raw := make([]byte, 0, len(nal)-1)
	zeros := 0
	for _, x := range nal[1:] {
		if zeros == 2 && x == 3 {
			zeros = 0
			continue
		}
		if x == 0 {
			zeros++
		} else {
			zeros = 0
		}
		raw = append(raw, x)
	}
	r := &bitReader{b: raw}
	profile, err := r.u(8)
	if err != nil {
		return 0, 0, false
	}
	if _, err = r.u(8); err != nil { // constraint flags + reserved
		return 0, 0, false
	}
	if _, err = r.u(8); err != nil { // level_idc
		return 0, 0, false
	}
	if _, err = r.ue(); err != nil { // seq_parameter_set_id
		return 0, 0, false
	}
	chroma := uint64(1)
	switch profile {
	case 100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135:
		chroma, err = r.ue()
		if err != nil || chroma > 3 {
			return 0, 0, false
		}
		if chroma == 3 {
			if _, err = r.u1(); err != nil { // separate_colour_plane_flag
				return 0, 0, false
			}
		}
		if _, err = r.ue(); err != nil { // bit_depth_luma_minus8
			return 0, 0, false
		}
		if _, err = r.ue(); err != nil { // bit_depth_chroma_minus8
			return 0, 0, false
		}
		if _, err = r.u1(); err != nil { // qpprime_y_zero_transform_bypass_flag
			return 0, 0, false
		}
		sp, err := r.u1()
		if err != nil { // seq_scaling_matrix_present_flag
			return 0, 0, false
		}
		if sp == 1 {
			n := 8
			if chroma == 3 {
				n = 12
			}
			for i := 0; i < n; i++ {
				p, err := r.u1()
				if err != nil {
					return 0, 0, false
				}
				if p == 1 {
					size := 16
					if i >= 6 {
						size = 64
					}
					if err := r.scalingList(size); err != nil {
						return 0, 0, false
					}
				}
			}
		}
	}
	if _, err = r.ue(); err != nil { // log2_max_frame_num_minus4
		return 0, 0, false
	}
	pocType, err := r.ue()
	if err != nil {
		return 0, 0, false
	}
	switch pocType {
	case 0:
		if _, err = r.ue(); err != nil { // log2_max_pic_order_cnt_lsb_minus4
			return 0, 0, false
		}
	case 1:
		if _, err = r.u1(); err != nil { // delta_pic_order_always_zero_flag
			return 0, 0, false
		}
		if _, err = r.se(); err != nil {
			return 0, 0, false
		}
		if _, err = r.se(); err != nil {
			return 0, 0, false
		}
		n, err := r.ue()
		if err != nil {
			return 0, 0, false
		}
		for i := uint64(0); i < n; i++ {
			if _, err = r.se(); err != nil {
				return 0, 0, false
			}
		}
	}
	if _, err = r.ue(); err != nil { // max_num_ref_frames
		return 0, 0, false
	}
	if _, err = r.u1(); err != nil { // gaps_in_frame_num_value_allowed_flag
		return 0, 0, false
	}
	wm, err := r.ue() // pic_width_in_mbs_minus1
	if err != nil {
		return 0, 0, false
	}
	hm, err := r.ue() // pic_height_in_map_units_minus1
	if err != nil {
		return 0, 0, false
	}
	fmo, err := r.u1() // frame_mbs_only_flag
	if err != nil {
		return 0, 0, false
	}
	if fmo == 0 {
		if _, err = r.u1(); err != nil { // mb_adaptive_frame_field_flag
			return 0, 0, false
		}
	}
	if _, err = r.u1(); err != nil { // direct_8x8_inference_flag
		return 0, 0, false
	}
	var cropL, cropR, cropT, cropB uint64
	if c, err := r.u1(); err != nil { // frame_cropping_flag
		return 0, 0, false
	} else if c == 1 {
		if cropL, err = r.ue(); err != nil {
			return 0, 0, false
		}
		if cropR, err = r.ue(); err != nil {
			return 0, 0, false
		}
		if cropT, err = r.ue(); err != nil {
			return 0, 0, false
		}
		if cropB, err = r.ue(); err != nil {
			return 0, 0, false
		}
	}
	// SubWidthC/SubHeightC per chroma_format_idc (ITU-T H.264 Table 6-1):
	// 1=4:2:0 -> 2,2; 2=4:2:2 -> 2,1; 3=4:4:4 -> 1,1.
	subW, subH := uint64(2), uint64(2)
	switch chroma {
	case 2:
		subW, subH = 2, 1
	case 3:
		subW, subH = 1, 1
	}
	width := (wm+1)*16 - (cropL+cropR)*subW
	height := (hm+1) * 16
	if fmo == 0 {
		height *= 2
	}
	height -= (cropT + cropB) * subH
	if width == 0 || height == 0 || width > 16384 || height > 16384 {
		return 0, 0, false
	}
	return int(width), int(height), true
}
