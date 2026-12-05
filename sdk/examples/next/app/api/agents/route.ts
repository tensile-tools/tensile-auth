import { auth } from '@/lib/auth'

// "Connect an agent": creates an agent for the signed-in person and returns its token once.
export const POST = auth.route(async () => {
  await auth.require({ action: 'agent.create', human: true })
  const me = auth.as(await auth.subject())
  const agent = await me.agents.create({ name: 'Example agent', scopes: [] })
  const { token } = await me.agents.delegate(agent.id, { scopes: [], ttl: '1h' })
  return Response.json({ agent: agent.id, token }, { status: 201 })
})
