{{- /* Only members of the Authentik group, and only user certificates. */ -}}
{{- if not (has "GROUP" .Token.groups) }}{{ fail "not a member of the GROUP group" }}{{ end -}}
{
	"type": "user",
	"keyId": {{ toJson .KeyID }},
	"principals": PRINCIPALS,
	"extensions": {{ toJson .Extensions }},
	"criticalOptions": {{ toJson .CriticalOptions }}
}
