import { auth } from '@/lib/auth'
import { db } from '@/lib/db'
import { SettingsForm } from './SettingsForm'

export default async function Settings() {
  const p = await auth.require({ action: 'settings.view', human: true })
  return <SettingsForm user={await db.user.findUniqueOrThrow({ where: { authUserId: p.user } })} />
}
