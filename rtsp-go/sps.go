package main

import "errors"

var errBadSPS = errors.New("unparseable SPS")

type bitReader struct {
	b   []byte
	pos int
	err bool
}

func (r *bitReader) u(n int) uint32 {
	var v uint32
	for i := 0; i < n; i++ {
		if r.pos >= len(r.b)*8 {
			r.err = true
			return 0
		}
		bit := (r.b[r.pos>>3] >> (7 - uint(r.pos&7))) & 1
		v = v<<1 | uint32(bit)
		r.pos++
	}
	return v
}

func (r *bitReader) ue() uint32 {
	zeros := 0
	for {
		bit := r.u(1)
		if r.err {
			return 0
		}
		if bit == 1 {
			break
		}
		zeros++
		if zeros > 31 {
			r.err = true
			return 0
		}
	}
	if zeros == 0 {
		return 0
	}
	v := r.u(zeros)
	return uint32((uint64(1) << zeros) - 1 + uint64(v))
}

func (r *bitReader) se() int32 {
	k := r.ue()
	if k&1 == 1 {
		return int32((k + 1) / 2)
	}
	return -int32(k / 2)
}

func (r *bitReader) skipScalingList(size int) {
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

func unescapeRBSP(b []byte) []byte {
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

// parseSPS returns the cropped frame size in pixels (H.264 7.3.2.1.1).
func parseSPS(nal []byte) (int, int, error) {
	if len(nal) < 4 || nal[0]&0x1f != 7 {
		return 0, 0, errBadSPS
	}
	r := &bitReader{b: unescapeRBSP(nal[1:])}
	profile := r.u(8)
	r.u(8) // constraint flags
	r.u(8) // level
	r.ue() // seq_parameter_set_id
	chroma := uint32(1)
	separate := false
	switch profile {
	case 100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135:
		chroma = r.ue()
		if chroma > 3 {
			return 0, 0, errBadSPS
		}
		if chroma == 3 {
			separate = r.u(1) == 1
		}
		r.ue()   // bit_depth_luma_minus8
		r.ue()   // bit_depth_chroma_minus8
		r.u(1)   // qpprime_y_zero_transform_bypass_flag
		if r.u(1) == 1 { // seq_scaling_matrix_present_flag
			n := 8
			if chroma == 3 {
				n = 12
			}
			for i := 0; i < n && !r.err; i++ {
				if r.u(1) == 1 {
					if i < 6 {
						r.skipScalingList(16)
					} else {
						r.skipScalingList(64)
					}
				}
			}
		}
	}
	r.ue() // log2_max_frame_num_minus4
	poc := r.ue()
	switch poc {
	case 0:
		r.ue() // log2_max_pic_order_cnt_lsb_minus4
	case 1:
		r.u(1) // delta_pic_order_always_zero_flag
		r.se() // offset_for_non_ref_pic
		r.se() // offset_for_top_to_bottom_field
		n := r.ue()
		if n > 255 {
			return 0, 0, errBadSPS
		}
		for i := uint32(0); i < n && !r.err; i++ {
			r.se()
		}
	}
	r.ue() // max_num_ref_frames
	r.u(1) // gaps_in_frame_num_value_allowed_flag
	wMbs := int64(r.ue()) + 1
	hMap := int64(r.ue()) + 1
	frameMbsOnly := int64(r.u(1))
	if frameMbsOnly == 0 {
		r.u(1) // mb_adaptive_frame_field_flag
	}
	r.u(1) // direct_8x8_inference_flag
	var cl, cr, ct, cb int64
	if r.u(1) == 1 {
		cl = int64(r.ue())
		cr = int64(r.ue())
		ct = int64(r.ue())
		cb = int64(r.ue())
	}
	if r.err {
		return 0, 0, errBadSPS
	}
	cropX, cropY := int64(1), 2-frameMbsOnly
	if !separate && chroma != 0 {
		subW, subH := int64(2), int64(2)
		if chroma == 2 {
			subH = 1
		}
		if chroma == 3 {
			subW, subH = 1, 1
		}
		cropX = subW
		cropY = subH * (2 - frameMbsOnly)
	}
	width := wMbs*16 - cropX*(cl+cr)
	height := (2-frameMbsOnly)*hMap*16 - cropY*(ct+cb)
	if width <= 0 || height <= 0 || width > 1<<16 || height > 1<<16 {
		return 0, 0, errBadSPS
	}
	return int(width), int(height), nil
}
