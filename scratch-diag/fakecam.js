// Fake RTSP camera: logs connections, answers DESCRIBE/SETUP/PLAY minimally.
const net = require('net');
const srv = net.createServer((s) => {
  console.log('CAMERA: connection accepted');
  s.on('data', (d) => {
    console.log('CAMERA recv: ' + JSON.stringify(d.toString('latin1').slice(0, 220)));
    const text = d.toString('latin1');
    const cseqm = /CSeq:\s*(\d+)/i.exec(text);
    const cseq = cseqm ? cseqm[1] : '1';
    const lines = text.split('\r\n');
    for (const line of lines) {
      const m = /^(\w+) (\S+) RTSP\/1\.0/.exec(line);
      if (!m) continue;
      if (m[1] === 'DESCRIBE') {
        const sdp = 'v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=test\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:trackID=1\r\n';
        s.write('RTSP/1.0 200 OK\r\nCSeq: ' + cseq + '\r\nContent-Type: application/sdp\r\nContent-Length: ' + Buffer.byteLength(sdp) + '\r\nSession: 12345678\r\n\r\n' + sdp);
      } else {
        s.write('RTSP/1.0 200 OK\r\nCSeq: ' + cseq + '\r\nSession: 12345678\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n');
      }
    }
  });
});
srv.listen(18554, '127.0.0.1', () => console.log('fake camera on 18554'));
const sink = net.createServer((s) => {
  console.log('SINK: connection accepted');
  s.on('data', (d) => console.log('SINK recv ' + d.length + ' bytes'));
});
sink.listen(18666, '127.0.0.1', () => console.log('fake sink on 18666'));
