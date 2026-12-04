
Java.perform(function() {
    // Bypass common root detection
    var rootPackages = [
        "com.noshufou.android.su",
        "com.noshufou.android.su.elite",
        "eu.chainfire.supersu",
        "com.koushikdutta.superuser",
        "com.thirdparty.superuser",
        "com.yellowes.su",
        "com.topjohnwu.magisk"
    ];
    
    var packageManager = Java.use("android.content.pm.PackageManager");
    packageManager.getPackageInfo.implementation = function(packageName, flags) {
        if (rootPackages.indexOf(packageName) !== -1) {
            send({type: "bypass", target: "root_package_check", package: packageName});
            throw Java.use("android.content.pm.PackageManager$NameNotFoundException").$new();
        }
        return this.getPackageInfo(packageName, flags);
    };
    
    // Bypass su binary checks
    var file = Java.use("java.io.File");
    file.exists.implementation = function() {
        var path = this.getAbsolutePath();
        if (path.indexOf("su") !== -1 || path.indexOf("superuser") !== -1) {
            send({type: "bypass", target: "su_binary_check", path: path});
            return false;
        }
        return this.exists();
    };
    
    send({type: "bypass", status: "Root detection bypass applied"});
});
