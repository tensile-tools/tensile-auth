import { auth } from '@/lib/auth'

type Ctx = { params: Promise<{ id: string }> }

// On a serverless platform, a function must outlive the approval wait:
// keep maxDuration at least the route's wait plus 5 seconds.
export const maxDuration = 30

// An agent may delete a repository only after its human approves it. Its
// retry waits up to 25 seconds for the person's tap.
export const DELETE = auth.approvable<Ctx>(
  { action: 'repo.delete', human: true },
  async (_req, { params }) => {
    const { id } = await params
    return { kind: 'repo.delete', resource: id, summary: `Delete the repository ${id}` }
  },
  async (_req, { principal }) => Response.json({ deleted: true, by: principal.agent ?? principal.user }),
  { wait: 25 },
)
