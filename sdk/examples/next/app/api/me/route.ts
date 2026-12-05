import { auth } from '@/lib/auth'

export const GET = auth.route(async () => {
  const p = await auth.require()
  return Response.json({ user: p.user, session: p.session })
})
