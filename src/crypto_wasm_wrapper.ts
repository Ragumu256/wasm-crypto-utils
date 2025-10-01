import {
    generate_aes_key as _generate_aes_key,
    generate_rsa_keypair as _generate_rsa_keypair,
    aes_encrypt as _aes_encrypt,
    aes_decrypt as _aes_decrypt,
    rsa_encrypt as _rsa_encrypt,
    rsa_decrypt as _rsa_decrypt,
    rsa_sign as _rsa_sign,
    rsa_verify as _rsa_verify
} from "./crypto_wasm.js";

export interface RsaKeypair {
    public_key: string,
    private_key: string
}

export interface EncryptAesResult {
    encrypted: string,
    nonce: string
}

type wrapReturn = string | boolean | RsaKeypair | EncryptAesResult;

function wrap(fn: (...args: string[]) => wrapReturn) {
    return async (...args: string[]): Promise<wrapReturn> => {
        const res = await fn(...args);

        if (fn === _generate_rsa_keypair) {
            return JSON.parse(res as string) as RsaKeypair;
        } else if (fn === _aes_encrypt) {
            return JSON.parse(res as string) as EncryptAesResult;
        } else if (fn === _rsa_verify) {
            return res as boolean;
        } else {
            return res;
        }
    };
}

export const generate_aes_key = wrap(_generate_aes_key);
export const generate_rsa_keypair = wrap(_generate_rsa_keypair);
export const aes_encrypt = wrap(_aes_encrypt);
export const aes_decrypt = wrap(_aes_decrypt);
export const rsa_encrypt = wrap(_rsa_encrypt);
export const rsa_decrypt = wrap(_rsa_decrypt);
export const rsa_sign = wrap(_rsa_sign);
export const rsa_verify = wrap(_rsa_verify);