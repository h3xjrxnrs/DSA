// script.js — повний робочий варіант для HTML з onclick="signDSA()" та onclick="verifyDSA()"

// ---------- УТИЛІТИ ----------
function toBigInt(val){
  try{
    if (typeof val === 'bigint') return val;
    if (val === '' || val === null || val === undefined) return null;
    if (typeof val === 'number') return BigInt(val);
    const s = String(val).trim();
    if (s.startsWith('0x') || s.startsWith('0X')) return BigInt(s);
    return BigInt(s);
  }catch(e){
    return null;
  }
}
function mod(a,m){ const r = a % m; return r >= 0n ? r : r + m; }

function modPow(base, exp, modn){
  base = mod(toBigInt(base), toBigInt(modn));
  exp = toBigInt(exp);
  modn = toBigInt(modn);
  let result = 1n;
  while(exp > 0n){
    if (exp & 1n) result = (result * base) % modn;
    base = (base * base) % modn;
    exp >>= 1n;
  }
  return result;
}
function egcd(a,b){
  a = toBigInt(a); b = toBigInt(b);
  if (b === 0n) return [a,1n,0n];
  const [g,x1,y1] = egcd(b, a % b);
  return [g, y1, x1 - (a / b) * y1];
}
function modInv(a,m){
  a = mod(toBigInt(a), toBigInt(m));
  const [g,x] = egcd(a,m);
  if (g !== 1n) return null;
  return mod(x,m);
}

// secure random BigInt in [min,max]
function randBetween(min, max){
  min = toBigInt(min); max = toBigInt(max);
  if (min > max) [min, max] = [max, min];
  const range = max - min + 1n;
  const bits = range.toString(2).length;
  const bytes = Math.ceil(bits / 8);
  const buf = new Uint8Array(bytes);
  while(true){
    crypto.getRandomValues(buf);
    let r = 0n;
    for(let i=0;i<buf.length;i++) r = (r << 8n) + BigInt(buf[i]);
    // reject bias
    const limit = (1n << BigInt(bytes*8)) - ((1n << BigInt(bytes*8)) % range);
    if (r < limit) return min + (r % range);
  }
}

// Miller-Rabin для BigInt (probable prime)
function isProbablePrime(n, k=8){
  n = toBigInt(n);
  if (!n) return false;
  if (n === 2n || n === 3n) return true;
  if (n < 2n || n % 2n === 0n) return false;
  // write n-1 = d * 2^s
  let s = 0n;
  let d = n - 1n;
  while (d % 2n === 0n){ d /= 2n; s += 1n; }
  witnessLoop:
  for (let i=0;i<k;i++){
    const a = randBetween(2n, n-2n);
    let x = modPow(a, d, n);
    if (x === 1n || x === n-1n) continue;
    for (let r=1n; r < s; r++){
      x = (x * x) % n;
      if (x === n-1n) continue witnessLoop;
    }
    return false;
  }
  return true;
}

// buf -> hex
function buf2hex(buffer){ return [...new Uint8Array(buffer)].map(b=>b.toString(16).padStart(2,'0')).join(''); }
async function sha1ToBigInt(msg){
  const enc = new TextEncoder().encode(msg);
  const hash = await crypto.subtle.digest('SHA-1', enc);
  return BigInt('0x'+buf2hex(hash));
}

function showOutput(el, html, isErr=false){
  if(!el) return;
  el.innerHTML = `<div style="color:${isErr? '#ff8fa3' : 'var(--text)'}">${html}</div>`;
}

// ---------- AUTO-COMPUTE g ----------
function computeCorrectG(p_in, q_in){
  const p = toBigInt(p_in), q = toBigInt(q_in);
  if (!p || !q) return null;
  if ((p - 1n) % q !== 0n) return null;
  const exp = (p - 1n) / q;
  // try small h values
  for (let h = 2n; h < p - 1n; h++){
    const g = modPow(h, exp, p);
    if (g > 1n) return g;
  }
  return null;
}

function autoFixGIfPossible(){
  const pVal = document.getElementById('p').value;
  const qVal = document.getElementById('q').value;
  if(!pVal || !qVal) return;
  const p = toBigInt(pVal), q = toBigInt(qVal);
  if (!isProbablePrime(p) || !isProbablePrime(q)) return;
  if ((p - 1n) % q !== 0n) return;
  const g = computeCorrectG(p, q);
  if (g) document.getElementById('g').value = g.toString();
}

// wire inputs p,q to auto-fix g
document.addEventListener('input', (e)=>{
  if (!e.target) return;
  const id = e.target.id;
  if (id === 'p' || id === 'q') {
    // small timeout to allow value to update
    setTimeout(autoFixGIfPossible, 50);
  }
});

// ---------- SIGNING (викликається з HTML кнопки onclick="signDSA()") ----------
async function signDSA(){
  const out = document.getElementById('signOut');
  try{
    const p_in = document.getElementById('p').value;
    const q_in = document.getElementById('q').value;
    const g_in = document.getElementById('g').value;
    const x_in = document.getElementById('x').value;
    const k_in = document.getElementById('k').value;
    const M = document.getElementById('msg').value || '';

    if (!p_in || !q_in || !g_in || !x_in) { showOutput(out,'Заповніть p, q, g, x.', true); return; }

    const p = toBigInt(p_in), q = toBigInt(q_in), g = toBigInt(g_in), x = toBigInt(x_in);
    let k = toBigInt(k_in);

    // Basic validations
    showOutput(out,'Перевірка параметрів...');
    await new Promise(r=>setTimeout(r,10));
    if (!isProbablePrime(p)) { showOutput(out,'p, ймовірно, не просте.', true); return; }
    if (!isProbablePrime(q)) { showOutput(out,'q, ймовірно, не просте.', true); return; }
    if ((p - 1n) % q !== 0n) { showOutput(out,'q не ділить (p−1).', true); return; }
    if (!(g > 1n && g < p)) { showOutput(out,'g має бути 1 < g < p.', true); return; }
    if (!(x > 0n && x < q)) { showOutput(out,'x має бути 0 < x < q.', true); return; }

    // if g likely not correct, auto-fix and inform
    const correctG = computeCorrectG(p,q);
    if (correctG && g !== correctG){
      document.getElementById('g').value = correctG.toString();
      showOutput(out,`g був некоректний — автоматично підставлено g = ${correctG.toString()}. Натисніть ще раз «Підписати» або підтвердіть.`, true);
      return;
    }

    // choose k if missing/invalid
    if (!k || k <= 0n || k >= q) {
      k = randBetween(1n, q - 1n);
    }

    // hash
    const H = await sha1ToBigInt(M);
    const Hm = mod(H, q);

    const r = mod(modPow(g, k, p), q);
    if (r === 0n) { showOutput(out,'Отримано r=0 — треба інше k (згенеруйте k знову).', true); return; }

    const kinv = modInv(k, q);
    if (kinv === null) { showOutput(out,'k не має оберненого в модулі q (оберіть інший k).', true); return; }

    const s = mod(kinv * (Hm + x * r), q);
    if (s === 0n) { showOutput(out,'Отримано s=0 — треба інше k (згенеруйте k знову).', true); return; }

    const Y = modPow(g, x, p);

    // show results
    const html = `
      <div class="step-active">Результати підписування</div>
      <div class="result-val">Y (відкритий ключ) = ${Y.toString()}</div>
      <div class="result-val">k (використане) = ${k.toString()}</div>
      <div class="result-val">r = ${r.toString()}</div>
      <div class="result-val">s = ${s.toString()}</div>
      <div class="sub">Примітка: з міркувань безпеки k має бути випадковим і таємним.</div>
    `;
    showOutput(out, html);

    // autofill verify side
    document.getElementById('vp').value = p.toString();
    document.getElementById('vq').value = q.toString();
    document.getElementById('vg').value = g.toString();
    document.getElementById('vY').value = Y.toString();
    document.getElementById('vmsg').value = M;
    document.getElementById('vr').value = r.toString();
    document.getElementById('vs').value = s.toString();

  }catch(e){
    showOutput(document.getElementById('signOut'), 'Помилка: ' + (e && e.message ? e.message : String(e)), true);
  }
}

// ---------- VERIFYING (викликається з HTML кнопки onclick="verifyDSA()") ----------
async function verifyDSA(){
  const out = document.getElementById('verifyOut');
  try{
    const p_in = document.getElementById('vp').value;
    const q_in = document.getElementById('vq').value;
    const g_in = document.getElementById('vg').value;
    const Y_in = document.getElementById('vY').value;
    const M = document.getElementById('vmsg').value || '';
    const r_in = document.getElementById('vr').value;
    const s_in = document.getElementById('vs').value;

    if (!p_in || !q_in || !g_in || !Y_in || !r_in || !s_in) { showOutput(out,'Заповніть всі поля для перевірки.', true); return; }

    const p = toBigInt(p_in), q = toBigInt(q_in), g = toBigInt(g_in), Y = toBigInt(Y_in);
    const r = toBigInt(r_in), s = toBigInt(s_in);

    if (r <= 0n || r >= q || s <= 0n || s >= q) { showOutput(out,'r та s мають задовольняти 0 < r,s < q.', true); return; }

    // quick consistency checks
    if (!isProbablePrime(p) || !isProbablePrime(q)) { showOutput(out,'p або q виглядають не простими.', true); return; }
    if ((p - 1n) % q !== 0n) { showOutput(out,'q не ділить (p−1).', true); return; }

    const H = await sha1ToBigInt(M);
    const Hm = mod(H, q);

    const sinv = modInv(s, q);
    if (sinv === null) { showOutput(out,'s не має оберненого за модулем q.', true); return; }

    const u1 = mod(Hm * sinv, q);
    const u2 = mod(r * sinv, q);

    const v1 = modPow(g, u1, p);
    const v2 = modPow(Y, u2, p);
    const v = mod((v1 * v2) % p, q);

    const ok = (v === r);

    const html = `
      <div class="step-active">Результат перевірки</div>
      <div>Обчислене v = ${v.toString()}</div>
      <div class="result-val">Підпис ${ok ? '<span style="color:#8ef7b0">ПІДТВЕРДЖЕНО</span>' : '<span style="color:#ff8fa3">НЕ ПІДТВЕРДЖЕНО</span>'}</div>
    `;
    showOutput(out, html);
  }catch(e){
    showOutput(document.getElementById('verifyOut'), 'Помилка: ' + (e && e.message ? e.message : String(e)), true);
  }
}

// ---------- ENTER KEY SHORTCUTS ----------
document.addEventListener('DOMContentLoaded', ()=>{
  const signInputs = ['p','q','g','x','k','msg'].map(id=>document.getElementById(id)).filter(Boolean);
  signInputs.forEach(i=> i.addEventListener('keydown', e=> { if (e.key === 'Enter') signDSA(); }) );

  const verInputs = ['vp','vq','vg','vY','vmsg','vr','vs'].map(id=>document.getElementById(id)).filter(Boolean);
  verInputs.forEach(i=> i.addEventListener('keydown', e=> { if (e.key === 'Enter') verifyDSA(); }) );
});
