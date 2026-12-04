
Java.perform(function() {
    // Monitor SharedPreferences access
    var sharedPrefs = Java.use("android.app.SharedPreferencesImpl");
    sharedPrefs.getString.implementation = function(key, defValue) {
        var result = this.getString(key, defValue);
        send({type: "prefs", operation: "getString", key: key, value: result});
        return result;
    };
    
    sharedPrefs.getInt.implementation = function(key, defValue) {
        var result = this.getInt(key, defValue);
        send({type: "prefs", operation: "getInt", key: key, value: result});
        return result;
    };
    
    var editor = Java.use("android.app.SharedPreferencesImpl$Editor");
    editor.putString.implementation = function(key, value) {
        send({type: "prefs", operation: "putString", key: key, value: value});
        return this.putString(key, value);
    };
    
    send({type: "prefs", status: "SharedPreferences monitoring applied"});
});
