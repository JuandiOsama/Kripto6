<?php
// Reset variabel setiap kali refresh (GET)
$privateKey = "";
$publicKey = "";
$signature = "";
$message = "";
$messageClass = "";
$documentValue = "";

// --- LOGIKA DETEKSI OTOMATIS PATH OPENSSL ---
$possible_paths = [
    "C:/xampp/php/extras/ssl/openssl.cnf",
    "C:/xampp/apache/bin/openssl.cnf",
    "D:/xampp/php/extras/ssl/openssl.cnf",
    "/etc/ssl/openssl.cnf", // Untuk Linux (jika nanti pindah hosting)
];

$opensslConfigPath = "";
foreach ($possible_paths as $path) {
    if (file_exists($path)) {
        $opensslConfigPath = $path;
        break;
    }
}
// --------------------------------------------

if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    $action = $_POST['action'];
    $documentValue = $_POST['document'] ?? '';

    // 1. GENERATE KEYPAIR
    if ($action == 'generate') {
        $config = [
            "digest_alg" => "sha256",
            "private_key_bits" => 2048,
            "private_key_type" => OPENSSL_KEYTYPE_RSA,
        ];

        // Hanya tambahkan config jika file ditemukan
        if (!empty($opensslConfigPath)) {
            $config["config"] = $opensslConfigPath;
        }

        $res = openssl_pkey_new($config);
        
        if ($res !== false) {
            openssl_pkey_export($res, $privateKey, null, $config);
            $keyDetails = openssl_pkey_get_details($res);
            $publicKey = $keyDetails['key'];
            $message = "Keypair baru berhasil dibuat!";
            $messageClass = "success";
        } else {
            // Jika gagal, tampilkan pesan error detail dari PHP
            $error_msg = "";
            while ($msg = openssl_error_string()) $error_msg .= " | " . $msg;
            $message = "Gagal membuat keypair! Sistem tidak menemukan openssl.cnf." . $error_msg;
            $messageClass = "error";
        }
    }

    // 2. SIGN DOCUMENT
    if ($action == 'sign') {
        $pkInput = $_POST['private_key'];
        if (strpos($pkInput, 'PRIVATE KEY') !== false) {
            if (openssl_sign($documentValue, $rawSign, $pkInput, OPENSSL_ALGO_SHA256)) {
                $signature = base64_encode($rawSign);
                $privateKey = $pkInput;
                $message = "Dokumen berhasil ditandatangani!";
                $messageClass = "success";
            } else {
                $message = "Gagal melakukan signing. Periksa format Private Key.";
                $messageClass = "error";
            }
        } else {
            $message = "Error: Anda harus menggunakan PRIVATE KEY untuk menandatangani!";
            $messageClass = "error";
        }
    }

    // 3. VERIFY DOCUMENT
    if ($action == 'verify') {
        $sigInput = $_POST['signature'];
        $pubInput = $_POST['public_key'];
        
        if (strpos($pubInput, 'PUBLIC KEY') !== false) {
            $verify = @openssl_verify($documentValue, base64_decode($sigInput), $pubInput, OPENSSL_ALGO_SHA256);
            $signature = $sigInput;
            $publicKey = $pubInput;

            if ($verify === 1) {
                $message = "✅ VERIFIKASI BERHASIL: Dokumen Asli & Utuh.";
                $messageClass = "success";
            } elseif ($verify === 0) {
                $message = "❌ TERDETEKSI MANIPULASI: Isi dokumen telah diubah!";
                $messageClass = "error";
            } else {
                $message = "Terjadi kesalahan teknis saat verifikasi.";
                $messageClass = "error";
            }
        } else {
            $message = "Error: Gunakan PUBLIC KEY untuk verifikasi!";
            $messageClass = "error";
            $publicKey = $pubInput;
            $signature = $sigInput;
        }
    }
}
?>

<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <title>Simulasi MitM Digital Signature</title>
    <style>
        body { font-family: 'Segoe UI', sans-serif; background: #f0f2f5; padding: 20px; }
        .container { max-width: 750px; margin: auto; background: white; padding: 30px; border-radius: 15px; box-shadow: 0 5px 25px rgba(0,0,0,0.1); }
        h2 { text-align: center; color: #1a73e8; }
        .info-path { font-size: 0.8em; color: #777; margin-bottom: 10px; text-align: center; }
        label { display: block; margin-top: 15px; font-weight: bold; }
        textarea, select, button { width: 100%; padding: 12px; margin-top: 8px; border: 1px solid #ddd; border-radius: 8px; box-sizing: border-box; }
        textarea { font-family: monospace; font-size: 12px; background: #fafafa; }
        button { background: #1a73e8; color: white; border: none; font-weight: bold; cursor: pointer; margin-top: 20px; }
        .alert { margin-top: 25px; padding: 15px; border-radius: 8px; text-align: center; font-weight: bold; }
        .success { background: #e6f4ea; color: #1e7e34; border: 1px solid #b7e1cd; }
        .error { background: #fce8e6; color: #d93025; border: 1px solid #f1998e; }
    </style>
</head>
<body>

<div class="container">
    <h2>Verifikator & Simulasi MitM</h2>
    <div class="info-path">
        Config OpenSSL: <?php echo $opensslConfigPath ?: '<span style="color:red">TIDAK DITEMUKAN</span>'; ?>
    </div>

    <form method="POST">
        <label>Pilih Langkah:</label>
        <select name="action">
            <option value="generate" <?php if(isset($_POST['action']) && $_POST['action']=='generate') echo 'selected'; ?>>1. Generate Keypair</option>
            <option value="sign" <?php if(isset($_POST['action']) && $_POST['action']=='sign') echo 'selected'; ?>>2. Tanda Tangani (Sign)</option>
            <option value="verify" <?php if(isset($_POST['action']) && $_POST['action']=='verify') echo 'selected'; ?>>3. Verifikasi Keaslian (Verify)</option>
        </select>

        <label>Isi Dokumen:</label>
        <textarea name="document" rows="2" placeholder="Contoh: Transfer ke Budi: Rp 100.000"><?php echo htmlspecialchars($documentValue); ?></textarea>

        <label>Private Key:</label>
        <textarea name="private_key" rows="4"><?php echo htmlspecialchars($privateKey); ?></textarea>

        <label>Public Key:</label>
        <textarea name="public_key" rows="4"><?php echo htmlspecialchars($publicKey); ?></textarea>

        <label>Digital Signature:</label>
        <textarea name="signature" rows="3"><?php echo htmlspecialchars($signature); ?></textarea>

        <button type="submit">Jalankan Proses</button>
    </form>

    <?php if ($message): ?>
        <div class="alert <?php echo $messageClass; ?>">
            <?php echo $message; ?>
        </div>
    <?php endif; ?>
</div>

</body>
</html>