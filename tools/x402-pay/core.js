// x402 v2 の支払いを組み立てる部分（画面を持たない。index.html と、node での確認の両方から使う）

// 支払いに使ってよい通貨。チェーンごとの USDC のコントラクト（これ以外を求められたら支払わない）
export const KNOWN = {
  'eip155:8453': { name: 'Base', chainId: '0x2105', usdc: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', explorer: 'https://basescan.org/tx/' },
  'eip155:84532': { name: 'Base Sepolia（テストネット）', chainId: '0x14a34', usdc: '0x036CbD53842c5426634e7929541eC2318f3dCF7e', explorer: 'https://sepolia.basescan.org/tx/' },
};
export const MAX_AMOUNT = 100000n;  // 1回に支払ってよい上限（0.1 USDC。USDC は小数6桁）

export function b64encode(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

export function b64decode(text) {
  const s = atob(String(text).trim());
  const bytes = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i);
  return JSON.parse(new TextDecoder().decode(bytes));
}

// 402 の応答から条件を選び、支払ってよい内容かを確かめる。だめなら理由を投げる。
export function pickRequirement(required, expectedPayTo) {
  if (!required || required.x402Version !== 2 || !Array.isArray(required.accepts)) throw new Error('x402 v2 の条件が読めません');
  const req = required.accepts.find((a) => a.scheme === 'exact' && KNOWN[a.network]);
  if (!req) throw new Error('対応しているチェーン（Base）の条件がありません');
  const known = KNOWN[req.network];
  if (String(req.asset).toLowerCase() !== known.usdc.toLowerCase()) throw new Error('求められた通貨が USDC ではありません: ' + req.asset);
  if (!/^\d+$/.test(String(req.amount)) || BigInt(req.amount) <= 0n || BigInt(req.amount) > MAX_AMOUNT) throw new Error('金額が上限（0.1 USDC）を超えています: ' + req.amount);
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(req.payTo))) throw new Error('受け取り先のアドレスが不正です');
  if (expectedPayTo && String(req.payTo).toLowerCase() !== expectedPayTo.toLowerCase()) throw new Error('受け取り先が、案内（/api/v1）のアドレスと違います: ' + req.payTo);
  if (!req.extra || !req.extra.name || !req.extra.version) throw new Error('署名に使う通貨の名前と版がありません');
  return req;
}

// 送金の許可（EIP-3009 の transferWithAuthorization）の中身。from が支払う人。
export function authorization(req, from, nowSeconds, nonceHex) {
  return {
    from, to: req.payTo, value: String(req.amount),
    validAfter: String(nowSeconds - 600), validBefore: String(nowSeconds + (req.maxTimeoutSeconds || 60)),
    nonce: nonceHex,
  };
}

// ウォレットに署名させるデータ（eth_signTypedData_v4 に渡す形）
export function typedData(req, auth) {
  return {
    types: {
      EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'version', type: 'string' }, { name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }],
      TransferWithAuthorization: [{ name: 'from', type: 'address' }, { name: 'to', type: 'address' }, { name: 'value', type: 'uint256' },
        { name: 'validAfter', type: 'uint256' }, { name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' }],
    },
    primaryType: 'TransferWithAuthorization',
    domain: { name: req.extra.name, version: req.extra.version, chainId: Number(req.network.split(':')[1]), verifyingContract: req.asset },
    message: auth,
  };
}

// PAYMENT-SIGNATURE ヘッダーに入れる中身。一覧（Bazaar）に載るよう、相手の resource と extensions をそのまま写す。
export function paymentPayload(required, req, auth, signature) {
  const p = { x402Version: 2, accepted: req, payload: { signature, authorization: auth } };
  if (required.resource) p.resource = required.resource;
  if (required.extensions) p.extensions = required.extensions;
  return p;
}

export function randomNonce() {
  return '0x' + [...crypto.getRandomValues(new Uint8Array(32))].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export const usdc = (amount) => (Number(BigInt(amount)) / 1e6).toString();
