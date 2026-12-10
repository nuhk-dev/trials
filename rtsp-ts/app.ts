import http from 'node:http';

const port = Number(process.env.PORT ?? '8080');

const server = http.createServer((_req, res) => {
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('ok\n');
});

server.listen(port, () => {
  console.log(`app listening on port ${port}`);
});
