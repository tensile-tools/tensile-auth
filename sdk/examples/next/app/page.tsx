import { auth } from '@/lib/auth'
import { SignOut } from './SignOut'

export default async function Home() {
  const p = await auth.principal()
  return (
    <main>
      <h1>tensile-auth example</h1>
      {p ? (
        <>
          <p data-testid="home-user">Signed in as {p.user}</p>
          <p><a href="/settings">Settings</a></p>
          <SignOut />
        </>
      ) : (
        <p><a href="/sign-in">Sign in</a></p>
      )}
    </main>
  )
}
