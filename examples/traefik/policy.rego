# The AuthZEN request portero sends is the OPA input:
# input.subject, input.action, input.resource, input.context.
package authzen

default allow := false

# Any signed-in caller may list todos (the gateway profile's default
# mapping: resource type "route", action = the HTTP method).
allow if {
	input.subject.type == "identity"
	input.resource.type == "route"
	input.resource.id == "/todos"
	input.action.name == "GET"
}

# Any signed-in caller may read one todo.
allow if {
	input.subject.type == "identity"
	input.resource.type == "todo"
	input.action.name == "can_read_todo"
}

# Only editors may change or delete one.
allow if {
	input.subject.properties.role == "editor"
	input.resource.type == "todo"
	input.action.name in {"can_update_todo", "can_delete_todo"}
}
