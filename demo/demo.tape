# The README demo. Render with demo/render.sh (vhs v0.12.1); the theme and
# shared settings come from demo/style/. Set lines go first: vhs ignores a
# Set that comes after any other command.
Set Width 1280
Require cargo
Require curl
Require openssl

# Build and start the stand-in PDP and portero out of sight. The marker is
# split with quotes so it only appears in the command's output, never in the
# typed line.
Hide
Type `source demo/setup.sh && echo "SETUP""_OK"`
Enter
Wait+Screen@600s /SETUP_OK/
Type "clear"
Enter
Sleep 300ms
Show

# curl plays the proxy: what Traefik sends for PUT https://todo.example/todos/1.
# No token: portero refuses without asking the PDP.
Type "curl http://127.0.0.1:28080/forward-auth -H 'X-Forwarded-Method: PUT' -H 'X-Forwarded-Uri: /todos/1'"
Sleep 400ms
Enter
Wait
Sleep 1.5s

# Alice's token verifies, and the PDP says a reader may not update a todo.
Up
Type ` -H "Authorization: Bearer $(./mint.sh alice reader)"`
Sleep 400ms
Enter
Wait
Sleep 1.5s

# Bob is an editor, so the same request is allowed.
Up
Backspace 14
Type `bob editor)"`
Sleep 400ms
Enter
Wait
Sleep 3s

Hide
Type "demo_cleanup"
Enter
Wait
