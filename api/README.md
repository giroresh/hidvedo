# API

[openapi.yaml](openapi.yaml) describes the complete API in OpenAPI 3.2, the open standard behind Swagger. The web page uses the same API. An automatic test ensures that the description and the program contain the same requests.

## Documentation page

The server includes Swagger UI. It works without internet access and loads nothing from other servers.

| Address | Content |
|---|---|
| `/api/docs` | Description of all requests. After the login, you can try them out |
| `/api/v1/openapi.yaml` | The description, for tools and code generators |

**"Try it out" works with real data.** Use `dry_run=true` first.

## For automation

- **Token:** an administrator creates it in the page under **Users → Programs (API tokens)**. Select only the scopes you need, for example `peers:read` and `peers:write`. The token is shown once; store it in your secret management tool. Send it as `Authorization: Bearer hv_…`.
- **Not possible with any token:** log in, change settings, create further tokens, change accounts of administrators, change the port, range or key of an interface, or copy its key.
- **Own ID:** `PUT /peers-by-external-id/{external_id}` creates or updates a device. The field `changed` shows whether something was different.
- **Test run:** `?dry_run=true` checks a request without changing anything. It corresponds to `--check` in Ansible.
- **Private keys:** let servers create their own key and send only the public key, or let them read the profile from the secret management tool. No secret then passes through your automation.

Example with the `uri` module of Ansible:

```yaml
- name: Register this server
  ansible.builtin.uri:
    url: "https://hidvedo.example.com/api/v1/peers-by-external-id/{{ inventory_hostname }}"
    method: PUT
    headers:
      Authorization: "Bearer {{ hidvedo_token }}"
    body_format: json
    body:
      interface_id: "{{ hidvedo_interface_id }}"
      kind: server
      name: "{{ inventory_hostname }}"
      owner: {type: group, id: "{{ hidvedo_group_id }}"}
      access: {mode: everything}
      key: {origin: device, public_key: "{{ wireguard_public_key }}"}
    status_code: [200, 201]
  register: result
  changed_when: result.json.changed
```

## Compatibility

- Within `/api/v1`, fields are only added, never removed or renamed. Other changes lead to `/api/v2`.
- Clients must ignore unknown fields.
- Error codes do not change their meaning.
