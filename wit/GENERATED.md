synra:plugin@1.0.0
world plugin
import host (49 function(s))
export lifecycle (5 function(s))
export share (2 function(s))
export actions (1 function(s))
export views (4 function(s))
export gestures (1 function(s))
40 gated function(s), 9 ungated, 37 distinct capabilit(ies)

ungated:
  env-sdk-version: reads a fact about the environment
  env-host-kind: reads a fact about the environment
  env-locale: reads a fact about the environment
  env-dark-mode: reads a fact about the environment
  env-monotonic-ms: reads a fact about the environment
  env-request-id: reads a fact about the environment
  env-can: reads a fact about the environment
  platform-capabilities: reads a fact about the environment
  plugin-id: reads a fact about the environment

gated:
  action-declare: action:declare:*
  action-invoke: action:invoke:*:*
  action-list: action:list
  device-broadcast: device:broadcast
  device-list: device:list
  device-plugin-status: device:send:*
  device-send: device:send:*
  event-emit: event:emit:*
  file-export: file:private:export
  file-import: file:private:import
  file-info: file:private:list
  file-list: file:private:list
  file-open: file:private:open
  file-remove: file:private:remove
  file-reveal: file:private:reveal
  input-session: device:input
  log: log:*
  network-fetch: network:fetch:*
  network-websocket: network:websocket:*
  platform-notify: platform:notify
  platform-open-path: platform:open-path
  platform-open-url: platform:open-url
  platform-read-clipboard: platform:read-clipboard
  platform-read-selection: platform:read-selection
  platform-reveal-path: platform:reveal-path
  platform-simulate-keys: platform:simulate-keys
  platform-write-clipboard: platform:write-clipboard
  secret-delete: storage:secure:write
  secret-get: storage:secure:read
  secret-set: storage:secure:write
  storage-delete: storage:local:write
  storage-get: storage:local:read
  storage-keys: storage:local:read
  storage-quota: storage:local:read
  storage-set: storage:local:write
  transfer-cancel: file:transfer:cancel
  transfer-list: file:transfer:read
  transfer-selection: file:transfer:send
  transfer-send: file:transfer:send
  transfer-status: file:transfer:read

capabilities:
  action:declare:*
  action:invoke:*:*
  action:list
  device:broadcast
  device:input
  device:list
  device:send:*
  event:emit:*
  file:private:export
  file:private:import
  file:private:list
  file:private:open
  file:private:remove
  file:private:reveal
  file:transfer:cancel
  file:transfer:read
  file:transfer:receive
  file:transfer:selection
  file:transfer:send
  log:*
  network:fetch:*
  network:websocket:*
  platform:control-pointer
  platform:notify
  platform:open-path
  platform:open-url
  platform:paste-clipboard
  platform:read-clipboard
  platform:read-selection
  platform:reveal-path
  platform:share-selection
  platform:simulate-keys
  platform:write-clipboard
  storage:local:read
  storage:local:write
  storage:secure:read
  storage:secure:write
