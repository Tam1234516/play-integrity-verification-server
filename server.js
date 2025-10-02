const express = require('express');
const { GoogleAuth } = require('google-auth-library');
const axios = require('axios');
const cors = require('cors');
require('dotenv').config();

const app = express();
app.use(express.json());
app.use(cors());

// Lấy biến môi trường
const CLOUD_PROJECT_NUMBER = process.env.CLOUD_PROJECT_NUMBER;
const API_KEY = process.env.API_KEY || 'your-secret-key'; // SỬ DỤNG KHÓA TỪ .env

// Khởi tạo Google Auth
const auth = new GoogleAuth({
    keyFile: process.env.GOOGLE_APPLICATION_CREDENTIALS,
    scopes: ['https://www.googleapis.com/auth/playintegrity']
});

// Health check endpoint
app.get('/', (req, res) => {
    res.json({ 
        status: 'Server is running',
        project: CLOUD_PROJECT_NUMBER 
    });
});

// Middleware xác thực API Key (PHẦN 6)
const authenticateApiKey = (req, res, next) => {
    const apiKey = req.headers['x-api-key'];
    
    if (apiKey !== API_KEY) {
        // Log lỗi hoặc chi tiết request bị từ chối
        console.error('Unauthorized access attempt!'); 
        return res.status(401).json({ error: 'Unauthorized' });
    }
    
    next();
};

// Verify integrity token endpoint
app.post('/verify-integrity', authenticateApiKey, async (req, res) => {
    const { token } = req.body;
    
    if (!token) {
        return res.status(400).json({ 
            success: false,
            error: 'Token is required' 
        });
    }
    
    try {
        // 1. Get access token
        const client = await auth.getClient();
        const accessToken = await client.getAccessToken();

        // 2. Call Google Play Integrity API
        const url = `https://playintegrity.googleapis.com/v1/projects/${CLOUD_PROJECT_NUMBER}/apps/-:decodeIntegrityToken`;

        const response = await axios.post(
            url,
            { integrity_token: token },
            {
                headers: {
                    'Authorization': `Bearer ${accessToken.token}`,
                    'Content-Type': 'application/json'
                }
            }
        );

        const data = response.data;
        // tokenPayloadExternal là JSON payload đã được giải mã
        const tokenPayload = data.tokenPayloadExternal; 

        // 3. Extract verdicts
        const appVerdict = tokenPayload?.appIntegrity?.appRecognitionVerdict;
        const deviceVerdict = tokenPayload?.deviceIntegrity?.deviceRecognitionVerdict || [];
        const accountVerdict = tokenPayload?.accountDetails?.appLicensingVerdict;

        // 4. Determine if valid
        const isValid = 
            appVerdict === 'PLAY_RECOGNIZED' && 
            (deviceVerdict.includes('MEETS_DEVICE_INTEGRITY') || 
             deviceVerdict.includes('MEETS_BASIC_INTEGRITY'));

        // 5. Response
        return res.json({
            success: true,
            valid: isValid,
            details: {
                appRecognition: appVerdict,
                deviceIntegrity: deviceVerdict,
                accountLicensing: accountVerdict,
                requestDetails: tokenPayload?.requestDetails
            },
            timestamp: new Date().toISOString()
        });

    } catch (error) {
        console.error('Verification error:', error.response?.data || error.message);
        
        return res.status(500).json({
            success: false,
            error: 'Verification failed',
            message: error.response?.data?.error?.message || error.message
        });
    }
});

// Start server
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Play Integrity Verification Server running on port ${PORT}`);
    console.log(`Project Number: ${CLOUD_PROJECT_NUMBER}`);
});