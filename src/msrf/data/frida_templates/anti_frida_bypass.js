
/*
 * msrf :: anti-frida-bypass
 * Hides common Frida/debugger detection signals for authorised testing.
 */

Java.perform(function () {
    function log(m) {
        send({
            tag: 'anti-frida-bypass',
            msg: m
        });
    }

    // 1. Debugger detection bypass
    try {
        var Debug = Java.use('android.os.Debug');

        Debug.isDebuggerConnected.implementation = function () {
            log('Debug.isDebuggerConnected -> false');
            return false;
        };
    } catch (e) {
        log('Debug hook error: ' + e);
    }

    // 2. File-based detection bypass
    try {
        var File = Java.use('java.io.File');

        // Save the original method before replacing it
        var originalExists = File.exists;

        File.exists.implementation = function () {
            var path = this.getAbsolutePath();

            if (
                path.indexOf('frida') !== -1 ||
                path.indexOf('/proc/') !== -1
            ) {
                log('File.exists("' + path + '") -> false');
                return false;
            }

            // Call the original method, not the replacement
            return originalExists.call(this);
        };
    } catch (e) {
        log('File.exists hook error: ' + e);
    }

    // 3. Runtime command detection bypass
    try {
        var Runtime = Java.use('java.lang.Runtime');

        // Save the original overload before replacing it
        var originalExec =
            Runtime.exec.overload('java.lang.String');

        originalExec.implementation = function (command) {
            if (
                command &&
                (
                    command.indexOf('frida') !== -1 ||
                    command.indexOf('ps') !== -1
                )
            ) {
                log('Runtime.exec("' + command + '") blocked');

                // Use the original overload to execute the fallback
                return originalExec.call(this, 'echo');
            }

            // Call the original overload for normal commands
            return originalExec.call(this, command);
        };
    } catch (e) {
        log('Runtime.exec hook error: ' + e);
    }

    log('Anti-Frida/debugger bypass installed');
});
