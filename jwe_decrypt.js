    const jose = require('jose');

    async function decryptJWE(encryptedToken, privateKeyPem) {
      try {
        const key = await jose.importPKCS8(privateKeyPem, 'RSA-OAEP'); // Or appropriate algorithm
        const { plaintext } = await jose.compactDecrypt(encryptedToken, key);
        return plaintext.toString(); // The decrypted payload, often a signed JWT
      } catch (error) {
        console.error('JWE Decryption failed:', error);
        throw error;
      }
    }

    // Example usage:
    // const privateKey = '-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----';
    // const jweToken = 'eyJhbGciOiJSU0Etd2l0aC1rbGVmIiwiZW5jIjoiQTI1NkdDTSJ9...';
    // decryptJWE(jweToken, privateKey).then(decryptedPayload => console.log(decryptedPayload));

    module.exports = { decryptJWE };