
Java.perform(function() {
    var classes = Java.enumerateLoadedClassesSync();
    send({type: "classes", count: classes.length, classes: classes});
});
