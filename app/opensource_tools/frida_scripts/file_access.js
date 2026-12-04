
Java.perform(function() {
    // Monitor file access
    var file = Java.use("java.io.File");
    file.exists.implementation = function() {
        var result = this.exists();
        if (result) {
            send({type: "file", operation: "exists", path: this.getAbsolutePath()});
        }
        return result;
    };
    
    var fileInputStream = Java.use("java.io.FileInputStream");
    fileInputStream.$init.overload('java.io.File').implementation = function(file) {
        send({type: "file", operation: "read", path: file.getAbsolutePath()});
        return this.$init(file);
    };
    
    var fileOutputStream = Java.use("java.io.FileOutputStream");
    fileOutputStream.$init.overload('java.io.File').implementation = function(file) {
        send({type: "file", operation: "write", path: file.getAbsolutePath()});
        return this.$init(file);
    };
    
    send({type: "file", status: "File access monitoring applied"});
});
