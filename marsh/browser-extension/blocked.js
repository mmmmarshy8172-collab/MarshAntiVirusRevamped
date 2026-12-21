'use strict';
document.getElementById('back').addEventListener('click', () => {
  if (history.length > 1) history.back();
  else window.location.replace('chrome://newtab/');
});
