import { Plugin } from "@opencode/plugin"
import { createHash, randomUUID } from "node:crypto"
import { constants } from "node:fs"
import { open, realpath } from "node:fs/promises"
import { basename, join } from "node:path"

// OpenCode V2, operator-installed local plugin.
// Only a handoff for review of a supported application design. No shell,
// Docker access, network access, arbitrary paths or deployment execution.
const action = "request_environment_review"
const candidatePath = "CVE/CVE2Patch/environment_pipeline/generated/compose.yaml"
const requestPath = "CVE/CVE2Patch/environment_pipeline/generated/deployment_request.json"
const maxBytes = 32 * 1024

export default Plugin.define({
  id: "cve2patch.environment-review",
  async setup(ctx) {
    await ctx.tool.transform((editor) => {
      editor.add({
        name: action,
        description: "Richiede la revisione dell'artefatto del progetto applicativo supportato. Salva una richiesta tracciata per l’operatore. Non esegue il deployment.",
        input: { type: "object", properties: {}, additionalProperties: false },
        options: { codemode: false },
        execute: async (input, context) => {
          if (input && Object.keys(input).length !== 0) {
            throw new Error("Questo strumento non accetta parametri.")
          }
          const source = { type: "tool" as const, messageID: context.messageID, id: context.id }
          await ctx.permission.assert({
            sessionID: context.sessionID, agent: context.agent, source,
            action, resources: ["*"], save: ["*"],
          })
          await ctx.permission.assert({
            sessionID: context.sessionID, agent: context.agent, source,
            action: "read", resources: [candidatePath], save: [candidatePath],
          })

          const root = await realpath(ctx.location.directory)
          if (!/^CVE2Patch-agent-test\.[A-Za-z0-9]+$/.test(basename(root))) {
            throw new Error("Consentito esclusivamente nella directory separata della prova applicativa.")
          }
          const expectedDir = join(root, "CVE", "CVE2Patch", "environment_pipeline", "generated")
          if (await realpath(expectedDir) !== expectedDir) {
            throw new Error("Directory degli artefatti non canonica; revisione necessaria.")
          }
          const handle = await open(join(root, candidatePath), constants.O_RDONLY | constants.O_NOFOLLOW)
          try {
            const info = await handle.stat()
            if (!info.isFile() || info.size === 0 || info.size > maxBytes) {
              throw new Error("Artefatto non valido o troppo grande.")
            }
            const raw = await handle.readFile()
            if (raw.length === 0 || raw.length > maxBytes) {
              throw new Error("Dimensione dell'artefatto non valida.")
            }
            await ctx.permission.assert({
              sessionID: context.sessionID, agent: context.agent, source,
              action: "edit", resources: [requestPath], save: [requestPath],
            })
            const request = {
              schema_version: 1,
              request_id: randomUUID(),
              requested_at_utc: new Date().toISOString(),
              status: "pending_operator_review",
              scope: "supported_application_design_review",
              candidate: candidatePath,
              candidate_sha256: createHash("sha256").update(raw).digest("hex"),
              validation: "not_executed",
              deployment: "not_executed",
            }
            // Never replace a pending request, never follow a symlink.
            const out = await open(join(root, requestPath),
              constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)
            try {
              await out.writeFile(JSON.stringify(request, null, 2) + "\n", "utf8")
            } finally {
              await out.close()
            }
            return { content: JSON.stringify({ ...request, request_file: requestPath }, null, 2) }
          } finally {
            await handle.close()
          }
        },
      })
    })
  },
})
