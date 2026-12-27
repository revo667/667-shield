param([Parameter(Mandatory)][string[]]$Files)
$ErrorActionPreference = 'Stop'
if (!$env:SHIELD_SIGN_PFX -or !$env:SHIELD_SIGN_PASSWORD) { throw 'Signing credentials are missing' }
$certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
    [Convert]::FromBase64String($env:SHIELD_SIGN_PFX), $env:SHIELD_SIGN_PASSWORD,
    [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
try {
    foreach ($file in $Files) {
        $signature = Set-AuthenticodeSignature -FilePath $file -Certificate $certificate -HashAlgorithm SHA256 -TimestampServer 'http://timestamp.digicert.com'
        if ($signature.Status -ne 'Valid') { throw "Invalid signature on $file" }
    }
} finally { $certificate.Dispose() }
