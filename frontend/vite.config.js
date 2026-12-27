import react from '@vitejs/plugin-react'
import tw from '@tailwindcss/vite'
export default {plugins:[react(),tw()],server:{proxy:{'/api':'http://127.0.0.1:8000'}}}
