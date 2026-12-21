'use strict';
const backButton = document.getElementById('back');
backButton.addEventListener('click', () => {
  if (history.length > 1) history.back();
  else {
    backButton.disabled = true;
    backButton.textContent = 'No previous page to return to';
  }
});
