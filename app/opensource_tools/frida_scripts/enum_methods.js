
Java.perform(function() {
    var targetClass = Java.use("%CLASS%");
    var methods = targetClass.class.getDeclaredMethods();
    var methodList = [];
    for (var i = 0; i < methods.length; i++) {
        methodList.push(methods[i].toString());
    }
    send({type: "methods", class: "%CLASS%", methods: methodList});
});
