const loginForm = document.getElementById('loginForm');
const registerForm = document.getElementById('registerForm');

document.querySelectorAll('[data-auth-tab]').forEach((tab) => {
  tab.addEventListener('click', () => {
    const target = tab.dataset.authTab;
    document.querySelectorAll('[data-auth-tab]').forEach(item => item.classList.toggle('active', item === tab));
    loginForm.hidden = target !== 'login';
    registerForm.hidden = target !== 'register';
    document.getElementById('authAlertContainer').innerHTML = '';
  });
});

const changeCredentialsForm = document.getElementById('changeCredentialsForm');

function showChangeCredentialsMode() {
  loginForm.hidden = true;
  registerForm.hidden = true;
  const tabs = document.querySelector('.auth-tabs');
  if (tabs) tabs.style.display = 'none';
  const roleInfo = document.querySelector('.role-info');
  if (roleInfo) roleInfo.style.display = 'none';
  changeCredentialsForm.hidden = false;
  document.getElementById('authAlertContainer').innerHTML = '';
}

async function redirectIfLoggedIn() {
  const { user } = await CTAdmin.api('/api/session');
  if (user) {
    if (user.mustChangeCredentials) {
      showChangeCredentialsMode();
    } else {
      window.location.href = 'dashboard.html';
    }
  }
}

loginForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  const submit = loginForm.querySelector('button[type="submit"]');
  submit.disabled = true;
  submit.textContent = 'Signing in...';

  try {
    const payload = {
      username: document.getElementById('loginUsername').value.trim(),
      password: document.getElementById('loginPassword').value
    };
    const response = await CTAdmin.api('/api/login', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
    if (response.user && response.user.mustChangeCredentials) {
      showChangeCredentialsMode();
    } else {
      window.location.href = 'dashboard.html';
    }
  } catch (error) {
    CTAdmin.showAlert(error.message, 'error', 'authAlertContainer');
  } finally {
    submit.disabled = false;
    submit.textContent = 'Login to Dashboard';
  }
});

registerForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  const submit = registerForm.querySelector('button[type="submit"]');
  submit.disabled = true;
  submit.textContent = 'Creating account...';

  try {
    const payload = {
      fullName: document.getElementById('registerFullName').value.trim(),
      email: document.getElementById('registerEmail').value.trim(),
      username: document.getElementById('registerUsername').value.trim(),
      password: document.getElementById('registerPassword').value
    };
    await CTAdmin.api('/api/register', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
    window.location.href = 'dashboard.html';
  } catch (error) {
    CTAdmin.showAlert(error.message, 'error', 'authAlertContainer');
  } finally {
    submit.disabled = false;
    submit.textContent = 'Create Teller Account';
  }
});

changeCredentialsForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  const submit = changeCredentialsForm.querySelector('button[type="submit"]');
  submit.disabled = true;
  submit.textContent = 'Saving changes...';

  try {
    const payload = {
      username: document.getElementById('newUsername').value.trim(),
      password: document.getElementById('newPassword').value
    };
    await CTAdmin.api('/api/change-credentials', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
    window.location.href = 'dashboard.html';
  } catch (error) {
    CTAdmin.showAlert(error.message, 'error', 'authAlertContainer');
  } finally {
    submit.disabled = false;
    submit.textContent = 'Save Credentials & Login';
  }
});

redirectIfLoggedIn().catch((error) => {
  console.error('Session check failed:', error);
});
