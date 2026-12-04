
Java.perform(function() {
    // Monitor network connections
    var url = Java.use("java.net.URL");
    url.openConnection.implementation = function() {
        send({type: "network", url: this.toString()});
        return this.openConnection();
    };
    
    var httpURLConnection = Java.use("javax.net.ssl.HttpsURLConnection");
    httpURLConnection.connect.implementation = function() {
        send({type: "network", url: this.getURL().toString(), type: "HTTPS"});
        return this.connect();
    };
    
    var okhttp = Java.use("okhttp3.OkHttpClient");
    okhttp.newCall.implementation = function(request) {
        send({type: "network", url: request.url().toString(), method: request.method()});
        return this.newCall(request);
    };
    
    send({type: "network", status: "Network monitoring applied"});
});
