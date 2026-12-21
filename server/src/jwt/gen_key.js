import { generateKeyPair, exportKey } from '@pq-jwt/core';
const { publicKey, secretKey } = generateKeyPair('ML-DSA-65');
console.log(`PQ_JWT_PUBLIC_KEY=${exportKey(publicKey)}`);
console.log("=========");
console.log(`PQ_JWT_SECRET_KEY=${exportKey(secretKey)}`);

// node gen_key.js >> .env