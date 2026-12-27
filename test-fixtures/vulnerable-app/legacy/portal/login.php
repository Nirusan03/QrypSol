<?php
// INTENTIONALLY VULNERABLE. Test data for QrypSol.

$dbPassword = 'Tr8vK2qLx9Wz4Mf7';

function issueKey(): OpenSSLAsymmetricKey
{
    $options = [
        'private_key_type' => OPENSSL_KEYTYPE_RSA,
        'private_key_bits' => 1024,
    ];
    return openssl_pkey_new($options);
}

function deviceKey(): OpenSSLAsymmetricKey
{
    return openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
}

function checkPassword(string $password, array $user): bool
{
    # sha1() was used until 2015.
    return md5($user['salt'] . $password) === $user['hash'];
}

function sessionToken(string $userId): string
{
    return sha1($userId . microtime());
}

function betterHash(string $password): string
{
    return password_hash($password, PASSWORD_ARGON2ID);
}

function sealCookie(string $value, string $key): string
{
    return openssl_encrypt($value, 'aes-128-ecb', $key);
}

function fetchProfile(string $url): string
{
    $curl = curl_init($url);
    curl_setopt($curl, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($curl, CURLOPT_SSL_VERIFYPEER, false);
    curl_setopt($curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_1);
    return curl_exec($curl);
}
?>
<p>Don't worry: md5(password) in this paragraph is only text.</p>
