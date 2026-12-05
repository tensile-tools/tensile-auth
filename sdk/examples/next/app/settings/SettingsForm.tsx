export function SettingsForm({ user }: { user: { authUserId: string; plan: string } }) {
  return (
    <section>
      <h1>Settings</h1>
      <p data-testid="settings-user">{user.authUserId}</p>
      <p>Plan: {user.plan}</p>
    </section>
  )
}
