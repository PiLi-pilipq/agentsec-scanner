import '@fontsource-variable/plus-jakarta-sans';
import '@fontsource-variable/noto-sans-sc';
import '@fontsource-variable/jetbrains-mono';
import { createApp } from 'vue';
import App from './App.vue';
import './styles.css';

if (window.agentsec) {
  document.documentElement.classList.add('desktop-shell');
  const ua = navigator.platform || navigator.userAgent;
  if (/mac/i.test(ua)) {
    document.documentElement.classList.add('platform-mac');
  } else if (/win/i.test(ua)) {
    document.documentElement.classList.add('platform-win');
  }
}

createApp(App).mount('#app');
