(() => {
  // Runs in workers: finds a counter so that SHA-256(nonce:counter) starts
  // with enough zero bits. crypto.subtle is not used because it is missing on
  // plain HTTP and slower for such short messages.
  function worker() {
    const K = new Int32Array(64), H0 = new Int32Array(8), w = new Int32Array(64);
    for (let n = 2, i = 0; i < 64; n++) {
      let prime = true;
      for (let d = 2; d * d <= n; d++) if (n % d === 0) { prime = false; break; }
      if (!prime) continue;
      const frac = x => ((x - Math.floor(x)) * 4294967296) | 0;
      if (i < 8) H0[i] = frac(Math.sqrt(n));
      K[i++] = frac(Math.cbrt(n));
    }
    // The message always fits one 64-byte block: 22 + 1 + at most 16 characters.
    function zeros(msg) {
      const len = msg.length;
      w.fill(0, 0, 16);
      for (let i = 0; i < len; i++) w[i >> 2] |= msg.charCodeAt(i) << (24 - (i & 3) * 8);
      w[len >> 2] |= 128 << (24 - (len & 3) * 8);
      w[15] = len * 8;
      let [a, b, c, d, e, f, g, h] = H0;
      for (let i = 0; i < 64; i++) {
        if (i > 15) {
          const x = w[i - 15], y = w[i - 2];
          w[i] = (w[i - 16] + w[i - 7]
            + ((x >>> 7 | x << 25) ^ (x >>> 18 | x << 14) ^ x >>> 3)
            + ((y >>> 17 | y << 15) ^ (y >>> 19 | y << 13) ^ y >>> 10)) | 0;
        }
        const t = (h + ((e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7))
          + (e & f ^ ~e & g) + K[i] + w[i]) | 0;
        const u = (((a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10))
          + (a & b ^ a & c ^ b & c)) | 0;
        h = g; g = f; f = e; e = (d + t) | 0; d = c; c = b; b = a; a = (t + u) | 0;
      }
      return Math.clz32(a + H0[0]);
    }
    onmessage = ({ data: { nonce, bits, start, step } }) => {
      for (let n = start, i = 1; ; n += step, i++) {
        if (zeros(nonce + ":" + n) >= bits) return postMessage({ found: n });
        if (i % 20000 === 0) postMessage({ tried: 20000 });
      }
    };
  }

  const bar = document.getElementById("b"), status = document.getElementById("s");
  const workers = [];
  const started = Date.now();
  let tried = 0, done = false;

  function fail(msg) {
    workers.forEach(w => w.terminate());
    status.textContent = msg;
    const b = document.createElement("button");
    b.textContent = C.retry;
    b.onclick = () => location.reload();
    status.after(b);
  }

  async function submit(counter) {
    done = true;
    workers.forEach(w => w.terminate());
    bar.style.transition = "width " + Math.max(200, C.show - (Date.now() - started)) + "ms linear";
    bar.style.width = "100%";
    try {
      const r = await fetch(C.verify, {
        method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: C.token, counter: String(counter), automated: navigator.webdriver === true }),
      });
      if (!r.ok) return fail(C.failed);
      // A reload loop would mean the browser did not keep the cookie.
      if (!navigator.cookieEnabled) return fail(C.cookies);
      setTimeout(() => location.reload(), Math.max(0, C.show - (Date.now() - started)));
    } catch { fail(C.failed); }
  }

  const url = URL.createObjectURL(new Blob(["(" + worker + ")()"], { type: "text/javascript" }));
  const count = Math.min(Math.max(navigator.hardwareConcurrency || 2, 1), 8);
  const expected = 2 ** C.bits;
  for (let i = 0; i < count; i++) {
    const w = new Worker(url);
    workers.push(w);
    w.onerror = () => { if (!done) { done = true; fail(C.failed); } };
    w.onmessage = ({ data }) => {
      if (done) return;
      if (data.found !== undefined) return submit(data.found);
      tried += data.tried;
      bar.style.width = (1 - Math.exp(-tried / expected)) * 95 + "%";
    };
    w.postMessage({ nonce: C.nonce, bits: C.bits, start: i, step: count });
  }
})();
