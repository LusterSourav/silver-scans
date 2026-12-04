
Java.perform(function() {
    // Hook cryptographic operations
    var cipher = Java.use("javax.crypto.Cipher");
    cipher.init.implementation = function(opmode, key, params) {
        send({type: "crypto", operation: "Cipher.init", algorithm: key.getAlgorithm()});
        return this.init(opmode, key, params);
    };
    
    cipher.doFinal.implementation = function(input) {
        var output = this.doFinal(input);
        send({type: "crypto", operation: "Cipher.doFinal", inputLength: input.length, outputLength: output.length});
        return output;
    };
    
    var messageDigest = Java.use("java.security.MessageDigest");
    messageDigest.digest.implementation = function(input) {
        var output = this.digest(input);
        send({type: "crypto", operation: "MessageDigest.digest", algorithm: this.getAlgorithm(), inputLength: input.length});
        return output;
    };
    
    send({type: "crypto", status: "Crypto hooks applied"});
});
