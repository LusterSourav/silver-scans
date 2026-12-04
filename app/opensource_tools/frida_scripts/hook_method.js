
Java.perform(function() {
    var targetClass = Java.use("%CLASS%");
    var targetMethod = targetClass["%METHOD%"];
    if (targetMethod) {
        targetMethod.implementation = function() {
            var args = Array.from(arguments);
            send({type: "call", class: "%CLASS%", method: "%METHOD%", args: args});
            var ret = targetMethod.apply(this, arguments);
            send({type: "return", class: "%CLASS%", method: "%METHOD%", return: ret});
            return ret;
        };
    }
});
