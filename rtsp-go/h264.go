package main

type bitReader struct {
	b   []byte
	pos int
	err bool
}

func (r *bitReader) bit() uint32 {
	if r.pos >= len(r.b)*8 {
		r.err = true
		return 0
	}
	v := (r.b[r.pos>>3] >> (7 - uint(r.pos&7))) & 1
	r.pos++
	return uint32(v)
}

func (r *bitReader) bits(n int) uint32 {
	var v uint32
	for i := 0; i < n; i++ {
		v = v<<1 | r.bit()
	}
	return v
}

func (r *bitReader) ue() uint32 {
	zeros := 0
	for r.bit() == 0 {
		if r.err || zeros >= 31 {
			r.err = true
			return 0
		}
		zeros++
	}
	if zeros == 0 {
		return 0
	}
	return (1<<uint(zeros) - 1) + r.bits(zeros)
}

func (r *bitReader) se() int32 {
	k := r.ue()
	if k&1 == 1 {
		return int32((k + 1) / 2)
	}
	return -int32(k / 2)
}

func removeEmulation(b []byte) []byte {
	out := make([]byte, 0, len(b))
	zeros := 0
	for _, c := range b {
		if zeros >= 2 && c == 3 {
			zeros = 0
			continue
		}
		out = append(out, c)
		if c == 0 {
			zeros++
		} else {
			zeros = 0
		}
	}
	return out
}

// parseSPS returns the cropped frame size from an SPS NAL unit (with header).
func parseSPS(nal []byte) (int, int, bool) {
	if len(nal) < 4 {
		return 0, 0, false
	}
	r := &bitReader{b: removeEmulation(nal[1:])}
	profile := r.bits(8)
	r.bits(16) // constraint flags, level
	r.ue()     // seq_parameter_set_id
	chroma := uint32(1)
	sep := uint32(0)
	switch profile {
	case 100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135:
		chroma = r.ue()
		if chroma > 3 {
			return 0, 0, false
		}
		if chroma == 3 {
			sep = r.bit()
		}
		r.ue()  // bit_depth_luma_minus8
		r.ue()  // bit_depth_chroma_minus8
		r.bit() // qpprime_y_zero_transform_bypass_flag
		if r.bit() == 1 { // seq_scaling_matrix_present_flag
			n := 8
			if chroma == 3 {
				n = 12
			}
			for i := 0; i < n && !r.err; i++ {
				if r.bit() == 0 {
					continue
				}
				size := 16
				if i >= 6 {
					size = 64
				}
				last, next := int32(8), int32(8)
				for j := 0; j < size && !r.err; j++ {
					if next != 0 {
						delta := r.se()
						next = ((last+delta)%256 + 256) % 256
					}
					if next != 0 {
						last = next
					}
				}
			}
		}
	}
	r.ue() // log2_max_frame_num_minus4
	poc := r.ue()
	switch poc {
	case 0:
		r.ue()
	case 1:
		r.bit()
		r.se()
		r.se()
		n := r.ue()
		if n > 255 {
			return 0, 0, false
		}
		for i := uint32(0); i < n && !r.err; i++ {
			r.se()
		}
	}
	r.ue()  // max_num_ref_frames
	r.bit() // gaps_in_frame_num_value_allowed_flag
	wmb := int(r.ue()) + 1
	hmu := int(r.ue()) + 1
	fmo := int(r.bit())
	if fmo == 0 {
		r.bit() // mb_adaptive_frame_field_flag
	}
	r.bit() // direct_8x8_inference_flag
	var cl, cr, ct, cb int
	if r.bit() == 1 {
		cl = int(r.ue())
		cr = int(r.ue())
		ct = int(r.ue())
		cb = int(r.ue())
	}
	if r.err || wmb > 1<<16 || hmu > 1<<16 {
		return 0, 0, false
	}
	cat := chroma
	if sep == 1 {
		cat = 0
	}
	cux, cuy := 1, 2-fmo
	if cat != 0 {
		subW, subH := 2, 2
		switch chroma {
		case 2:
			subW, subH = 2, 1
		case 3:
			subW, subH = 1, 1
		}
		cux = subW
		cuy = subH * (2 - fmo)
	}
	w := wmb*16 - cux*(cl+cr)
	h := (2-fmo)*hmu*16 - cuy*(ct+cb)
	if w <= 0 || h <= 0 {
		return 0, 0, false
	}
	return w, h, true
}
