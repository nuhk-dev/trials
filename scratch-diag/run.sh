#!/bin/bash
cd "$(dirname "$0")/.."
node scratch-diag/fakecam.js > scratch-diag/fake.log 2>&1 &
FAKE=$!
sleep 1
CAMERAS="$PWD/scratch-diag/cameras.json" SINK=127.0.0.1:18666 PORT=18777 timeout 6 node rtsp-ts/app.ts > scratch-diag/app.log 2>&1
echo "app exit: $?"
kill $FAKE 2>/dev/null
echo "=== app.log ==="
cat scratch-diag/app.log
echo "=== fake.log ==="
cat scratch-diag/fake.log
