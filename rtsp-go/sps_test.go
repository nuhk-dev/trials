package main

import "testing"

// se appends a signed exp-Golomb code.
func (w *bw) se(v int) {
	if v <= 0 {
		w.ue(-2 * v)
	} else {
		w.ue(2*v - 1)
	}
}

// buildSPSFull builds a spec-shaped SPS NAL: profile, 4:2:0 (or the given
// chroma), optional scaling matrices, frame_mbs_only, cropping.
// mbsH counts macroblock rows (a field's rows when interlaced).
func buildSPSFull(profile, mbsW, mbsH, fmo, l, r, t, b int, scaling bool) []byte {
	w := &bw{}
	w.u(profile, 8)
	w.u(0, 8) // constraint flags
	if profile == 244 {
		w.u(0, 8) // extra constraint bits
	}
	w.u(40, 8) // level_idc
	w.ue(0)    // seq_parameter_set_id
	if isScalingProfile(profile) {
		w.ue(1) // chroma_format_idc = 4:2:0
		w.ue(0) // chroma_qp_index_offset
		w.ue(0) // second_chroma_qp_index_offset
		w.u(0, 1)
		w.u(boolBit(scaling), 1) // seq_scaling_matrix_present
		if scaling {
			for i := 0; i < 8; i++ {
				w.u(1, 1) // present
				size := 16
				if i >= 6 {
					size = 64
				}
				w.ue(8) // scaling_list_id[0] is ue(v)
				for j := 1; j < size; j++ {
					w.se(-1) // deltas are se(v)
				}
			}
		}
	}
	w.ue(0)  // log2_max_frame_num_minus4
	w.ue(0)  // pic_order_cnt_type
	w.ue(3)  // log2_max_pic_order_cnt_lsb_minus4
	w.ue(1)  // max_num_ref_frames
	w.u(0, 1)
	w.ue(mbsW - 1) // pic_width_in_mbs_minus1
	w.ue(mbsH - 1) // pic_height_in_map_units_minus1
	w.u(fmo, 1)    // frame_mbs_only_flag
	if fmo == 0 {
		w.u(0, 1) // mb_adaptive_frame_field_flag
	}
	w.u(1, 1) // direct_8x8_inference_flag
	crop := l+r+t+b > 0
	w.u(boolBit(crop), 1)
	if crop {
		w.ue(l)
		w.ue(r)
		w.ue(t)
		w.ue(b)
	}
	return append([]byte{0x67}, w.bytes()...)
}

func boolBit(v bool) int {
	if v {
		return 1
	}
	return 0
}

func TestSPSDimsVariants(t *testing.T) {
	cases := []struct {
		name             string
		sps              []byte
		w, h             int
	}{
		// 1280x720 baseline (x264-style, no scaling fields)
		{"720p baseline", buildSPSFull(66, 80, 45, 1, 0, 0, 0, 0, false), 1280, 720},
		// 1920x1080 high, no scaling matrices: 120x68 mbs, 8 rows cropped
		{"1080p high", buildSPSFull(100, 120, 68, 1, 0, 0, 0, 4, false), 1920, 1080},
		// 2560x1440 high with scaling matrices: 160x90 mbs
		{"1440p high scaling", buildSPSFull(100, 160, 90, 1, 0, 0, 0, 0, true), 2560, 1440},
		// 1920x1080 interlaced high with cropping: 120x34 field rows ->
		// 1088, crop top/bottom 1 each with unit 4 -> 1080
		{"1080i high crop", buildSPSFull(100, 120, 34, 0, 0, 0, 1, 1, false), 1920, 1080},
		// 1366x768 baseline with cropping: 86*16=1376, right 5*2 -> 1366
		{"1366x768 crop", buildSPSFull(66, 86, 48, 1, 0, 5, 0, 0, false), 1366, 768},
		// 640x480 baseline: 40x30 mbs
		{"640x480", buildSPSFull(66, 40, 30, 1, 0, 0, 0, 0, false), 640, 480},
	}
	for _, c := range cases {
		w, h, ok := spsDims(c.sps)
		if !ok {
			t.Errorf("%s: parse failed, sps=% x", c.name, c.sps)
			continue
		}
		if w != c.w || h != c.h {
			t.Errorf("%s: got %dx%d want %dx%d", c.name, w, h, c.w, c.h)
		}
	}
}
