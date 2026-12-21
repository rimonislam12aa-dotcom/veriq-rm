import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { hashAdminPassword } from '../server/adminAuth.js';

async function main() {
  const envPass = process.env.VERIQ_ADMIN_PASSWORD_INPUT;
  let password = envPass ?? '';

  if (!password) {
    const rl = readline.createInterface({ input, output });
    try {
      password = await rl.question('Enter new admin password (>= 12 chars): ');
    } finally {
      rl.close();
    }
  }

  const hash = hashAdminPassword(password.trim());
  console.log('\nAdd this to your server environment as ADMIN_PASSWORD_HASH:');
  console.log(hash);
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : 'Failed to hash password');
  process.exit(1);
});
