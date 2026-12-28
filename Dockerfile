# Use official lightweight Node.js LTS image on Alpine
FROM node:22-alpine

# Set working directory inside the container
WORKDIR /usr/src/app

# Copy package dependency files
COPY package.json package-lock.json ./

# Install production dependencies
RUN npm ci --only=production
RUN apk add --no-cache tzdata
ENV TZ=Asia/Kolkata
ENV OBJECT_STORAGE=local
ENV UPLOAD_DIR=/data/bgpl/uploads
ENV PRIVATE_UPLOAD_DIR=/data/bgpl/private-uploads
# Copy the rest of the application source code
COPY . .

# Ensure the local uploads directory exists for Multer
RUN mkdir -p public/uploads

# Expose the application port
EXPOSE 5000
VOLUME ["/data/bgpl"]

# Set default environment variables
ENV PORT=5000

# Start the Node.js application
CMD ["node", "server.js"]