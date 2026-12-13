declare module 'h264-interp-utils' {
  export interface CropRect {
    x: number;
    y: number;
    width: number;
    height: number;
  }

  export class SPS {
    constructor(nal: Uint8Array | number[]);
    success: boolean;
    picWidth: number;
    picHeight: number;
    cropRect: CropRect;
    profile_idc: number;
    level_idc: number;
    MIME: string;
  }

  export class PPS {
    constructor(nal: Uint8Array | number[]);
    success: boolean;
  }

  export class Bitstream {
    constructor(data: Uint8Array | number[]);
    [key: string]: unknown;
  }

  const h264tools: {
    SPS: typeof SPS;
    PPS: typeof PPS;
    Bitstream: typeof Bitstream;
    [key: string]: unknown;
  };
  export default h264tools;
}
