import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

interface XAESCipher {
  encrypt(plaintext: Buffer, additionalData?: Buffer): Buffer;
  decrypt(ciphertext: Buffer, additionalData?: Buffer): Buffer;
}

function aes256Encrypt(key: Buffer, plaintext: Buffer): Buffer {
  const cipher = createCipheriv('aes-256-ecb', key, null);
  cipher.setAutoPadding(false);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

function xorBuffers(a: Buffer, b: Buffer): Buffer {
  const result = Buffer.alloc(a.length);
  for (let i = 0; i < a.length; i++) {
    result[i] = a[i]! ^ b[i]!;
  }
  return result;
}

function leftShift(buffer: Buffer): Buffer {
  const result = Buffer.alloc(buffer.length);
  let carry = 0;
  
  for (let i = buffer.length - 1; i >= 0; i--) {
    const byte = buffer[i]!;
    result[i] = ((byte << 1) | carry) & 0xff;
    carry = (byte >> 7) & 1;
  }
  
  return result;
}

function deriveKey(key: Buffer, nonce: Buffer): { derivedKey: Buffer; derivedNonce: Buffer } {
  const zeroBlock = Buffer.alloc(16, 0);
  const L = aes256Encrypt(key, zeroBlock);
  
  const msb = (L[0]! >> 7) & 1;
  let K1 = leftShift(L);
  
  if (msb === 1) {
    const rb = Buffer.alloc(16, 0);
    rb[15] = 0b10000111;
    K1 = xorBuffers(K1, rb);
  }
  
  const M1 = Buffer.concat([
    Buffer.from([0x00, 0x01, 0x58, 0x00]),
    nonce.subarray(0, 12)
  ]);
  
  const M2 = Buffer.concat([
    Buffer.from([0x00, 0x02, 0x58, 0x00]),
    nonce.subarray(0, 12)
  ]);
  
  const K1_part = aes256Encrypt(key, xorBuffers(M1, K1));
  const K2_part = aes256Encrypt(key, xorBuffers(M2, K1));
  
  const derivedKey = Buffer.concat([K1_part, K2_part]);
  const derivedNonce = nonce.subarray(12);
  
  return { derivedKey, derivedNonce };
}

export function createXAES256GCM(key: Buffer): XAESCipher {
  if (key.length !== 32) {
    throw new Error('Key must be 32 bytes');
  }
  
  return {
    encrypt(plaintext: Buffer, additionalData?: Buffer): Buffer {
      const nonce = randomBytes(24);
      const { derivedKey, derivedNonce } = deriveKey(key, nonce);
      
      const cipher = createCipheriv('aes-256-gcm', derivedKey, derivedNonce);
      
      if (additionalData) {
        cipher.setAAD(additionalData);
      }
      
      const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      const tag = cipher.getAuthTag();
      
      return Buffer.concat([nonce, tag, encrypted]);
    },
    
    decrypt(ciphertext: Buffer, additionalData?: Buffer): Buffer {
      if (ciphertext.length < 40) {
        throw new Error('Ciphertext too short');
      }
      
      const nonce = ciphertext.subarray(0, 24);
      const tag = ciphertext.subarray(24, 40);
      const encrypted = ciphertext.subarray(40);
      
      const { derivedKey, derivedNonce } = deriveKey(key, nonce);
      
      const decipher = createDecipheriv('aes-256-gcm', derivedKey, derivedNonce);
      decipher.setAuthTag(tag);
      
      if (additionalData) {
        decipher.setAAD(additionalData);
      }
      
      return Buffer.concat([decipher.update(encrypted), decipher.final()]);
    }
  };
}

function runTests(): void {
  console.log('Testing XAES-256-GCM Implementation\n');

  console.log('Test 1: Basic encryption and decryption');
  const key1 = randomBytes(32);
  const cipher1 = createXAES256GCM(key1);
  const plaintext1 = Buffer.from('Hello, World!');
  const ciphertext1 = cipher1.encrypt(plaintext1);
  const decrypted1 = cipher1.decrypt(ciphertext1);
  console.log('Plaintext:', plaintext1.toString());
  console.log('Decrypted:', decrypted1.toString());
  console.log('Match:', plaintext1.equals(decrypted1) ? '✓' : '✗');
  console.log();

  console.log('Test 2: Encryption with additional data');
  const key2 = randomBytes(32);
  const cipher2 = createXAES256GCM(key2);
  const plaintext2 = Buffer.from('Authenticated message');
  const aad2 = Buffer.from('Additional authenticated data');
  const ciphertext2 = cipher2.encrypt(plaintext2, aad2);
  const decrypted2 = cipher2.decrypt(ciphertext2, aad2);
  console.log('Plaintext:', plaintext2.toString());
  console.log('Decrypted:', decrypted2.toString());
  console.log('Match:', plaintext2.equals(decrypted2) ? '✓' : '✗');
  console.log();

  console.log('Test 3: Large message');
  const key3 = randomBytes(32);
  const cipher3 = createXAES256GCM(key3);
  const plaintext3 = randomBytes(1024 * 10);
  const ciphertext3 = cipher3.encrypt(plaintext3);
  const decrypted3 = cipher3.decrypt(ciphertext3);
  console.log('Plaintext size:', plaintext3.length, 'bytes');
  console.log('Ciphertext size:', ciphertext3.length, 'bytes');
  console.log('Match:', plaintext3.equals(decrypted3) ? '✓' : '✗');
  console.log();

  console.log('Test 4: Multiple encryptions with same key produce different ciphertexts');
  const key4 = randomBytes(32);
  const cipher4 = createXAES256GCM(key4);
  const plaintext4 = Buffer.from('Same message');
  const ciphertext4a = cipher4.encrypt(plaintext4);
  const ciphertext4b = cipher4.encrypt(plaintext4);
  console.log('Ciphertexts are different:', !ciphertext4a.equals(ciphertext4b) ? '✓' : '✗');
  console.log('Both decrypt correctly:', 
    cipher4.decrypt(ciphertext4a).equals(plaintext4) && 
    cipher4.decrypt(ciphertext4b).equals(plaintext4) ? '✓' : '✗');
  console.log();

  console.log('Test 5: Wrong AAD causes decryption failure');
  const key5 = randomBytes(32);
  const cipher5 = createXAES256GCM(key5);
  const plaintext5 = Buffer.from('Secret message');
  const aad5 = Buffer.from('Correct AAD');
  const wrongAad5 = Buffer.from('Wrong AAD');
  const ciphertext5 = cipher5.encrypt(plaintext5, aad5);
  
  try {
    cipher5.decrypt(ciphertext5, wrongAad5);
    console.log('Wrong AAD detection: ✗ (should have thrown error)');
  } catch (error) {
    console.log('Wrong AAD detection: ✓');
  }
  console.log();

  console.log('Test 6: Tampered ciphertext causes decryption failure');
  const key6 = randomBytes(32);
  const cipher6 = createXAES256GCM(key6);
  const plaintext6 = Buffer.from('Original message');
  const ciphertext6 = cipher6.encrypt(plaintext6);
  const tampered6 = Buffer.from(ciphertext6);
  tampered6[tampered6.length - 1] = tampered6[tampered6.length - 1]! ^ 1;
  
  try {
    cipher6.decrypt(tampered6);
    console.log('Tamper detection: ✗ (should have thrown error)');
  } catch (error) {
    console.log('Tamper detection: ✓');
  }
  console.log();

  console.log('Test 7: Empty plaintext');
  const key7 = randomBytes(32);
  const cipher7 = createXAES256GCM(key7);
  const plaintext7 = Buffer.alloc(0);
  const ciphertext7 = cipher7.encrypt(plaintext7);
  const decrypted7 = cipher7.decrypt(ciphertext7);
  console.log('Empty message match:', plaintext7.equals(decrypted7) ? '✓' : '✗');
  console.log();

  console.log('Test 8: Invalid key size');
  try {
    createXAES256GCM(randomBytes(16));
    console.log('Key validation: ✗ (should have thrown error)');
  } catch (error) {
    console.log('Key validation: ✓');
  }
  console.log();

  console.log('All tests completed!');
}

runTests();