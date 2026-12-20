import com.android.apksig.ApkSigner;
import com.android.apksig.ApkVerifier;
import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.List;

/** Signs an APK with the release key and verifies the result. Usage: release.p12 password.txt in.apk out.apk (classpath: apksig.jar) */
public class Sign {
    public static void main(String[] a) throws Exception {
        char[] pass = Files.readString(Path.of(a[1])).trim().toCharArray(); // read here, not passed on the command line where other programs can see it
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(Path.of(a[0]))) { ks.load(in, pass); }
        String alias = ks.aliases().nextElement();
        PrivateKey key = (PrivateKey) ks.getKey(alias, pass);
        X509Certificate cert = (X509Certificate) ks.getCertificate(alias);
        ApkSigner.SignerConfig signer = new ApkSigner.SignerConfig.Builder("CERT", new com.android.apksig.KeyConfig.Jca(key), List.of(cert)).build();
        new ApkSigner.Builder(List.of(signer)).setInputApk(new File(a[2])).setOutputApk(new File(a[3])).setMinSdkVersion(26).build().sign();

        ApkVerifier.Result r = new ApkVerifier.Builder(new File(a[3])).setMinCheckedPlatformVersion(26).build().verify();
        if (!r.isVerified()) {
            for (Object e : r.getErrors()) System.err.println(e);
            System.exit(1);
        }
        System.out.println("signed and verified (v2 " + r.isVerifiedUsingV2Scheme() + ", v3 " + r.isVerifiedUsingV3Scheme() + "), certificate SHA-256 "
            + java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(cert.getEncoded())));
    }
}
