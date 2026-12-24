// cloudflare-waf-gitops-scheduler
//
// Cloudflare Cron Triggers start this repo's GitHub Actions workflows on time.
// GitHub's own `schedule:` events are often delayed or dropped, so the timing
// lives here instead and the workflows only listen for workflow_dispatch.
//
// Each cron expression (UTC) maps to one workflow and its inputs. The cron
// list itself is in terraform/scheduler.tf; keep the two in sync.
//
// Bindings:
//   GITHUB_REPO   plain text, "owner/repo" (set by OpenTofu)
//   GITHUB_TOKEN  secret, set by hand in the dashboard (never in Git or state):
//                 a fine-grained token for this repo only, Actions: read and write.

const JOBS = {
  "41 */3 * * *": { workflow: "detect-scanners.yml", inputs: {} },
  "23 0 * * *": { workflow: "usage-report.yml", inputs: {} },
  "17 7 * * *": { workflow: "tofu.yml", inputs: { drift_check: "true" } },
  "53 5 * * *": { workflow: "sync-spamhaus.yml", inputs: {} },
};

export default {
  async scheduled(event, env) {
    const job = JOBS[event.cron];
    if (!job) {
      throw new Error(`No workflow mapped to cron "${event.cron}". Update JOBS in worker/scheduler.js.`);
    }
    if (!env.GITHUB_TOKEN) {
      throw new Error("GITHUB_TOKEN secret is not set on this Worker.");
    }

    const url = `https://api.github.com/repos/${env.GITHUB_REPO}/actions/workflows/${job.workflow}/dispatches`;
    const res = await fetch(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.GITHUB_TOKEN}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "cloudflare-waf-gitops-scheduler",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ ref: "main", inputs: job.inputs }),
    });

    // GitHub answers 204 No Content when the run is queued.
    if (res.status !== 204) {
      const detail = (await res.text()).slice(0, 300);
      // Thrown errors show up as failed invocations in Workers Logs.
      throw new Error(`Dispatch of ${job.workflow} failed: HTTP ${res.status} ${detail}`);
    }
    console.log(`Dispatched ${job.workflow} (cron "${event.cron}")`);
  },
};
