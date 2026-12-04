
Java.perform(function() {
    // Bypass common SSL pinning implementations
    var okhttp3 = Java.use("okhttp3.OkHttpClient");
    okhttp3.setCertificatePinner.implementation = function(pinner) {
        send({type: "bypass", target: "OkHttpClient.setCertificatePinner"});
        return this.setCertificatePinner(pinner);
    };
    
    var trustManager = Java.use("javax.net.ssl.X509TrustManager");
    trustManager.checkServerTrusted.implementation = function(chain, authType) {
        send({type: "bypass", target: "X509TrustManager.checkServerTrusted"});
        return;
    };
    
    var sslContext = Java.use("javax.net.ssl.SSLContext");
    sslContext.init.implementation = function(keyManagers, trustManagers, secureRandom) {
        send({type: "bypass", target: "SSLContext.init"});
        return this.init(keyManagers, trustManagers, secureRandom);
    };
    
    send({type: "bypass", status: "SSL pinning bypass applied"});
});
