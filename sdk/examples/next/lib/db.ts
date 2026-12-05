// A stand-in for the app's database: users keyed by their tensile-auth ID.
const users = new Map<string, { authUserId: string; plan: string }>()

export const db = {
  user: {
    async findUniqueOrThrow({ where }: { where: { authUserId: string } }) {
      let u = users.get(where.authUserId)
      if (!u) users.set(where.authUserId, (u = { authUserId: where.authUserId, plan: 'free' }))
      return u
    },
  },
}
