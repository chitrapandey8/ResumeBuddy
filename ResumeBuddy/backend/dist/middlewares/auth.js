import jwt, {} from 'jsonwebtoken';
import { redisClient } from "../db/redisClient.js";
export const authMiddleware = async (req, res, next) => {
    try {
        const token = req.cookies.token;
        if (!token) {
            return res.status(401).json({ message: "Unauthorized" });
        }
        // Redis blacklist check
        const isBlacklisted = await redisClient.get(`bl_${token}`);
        if (isBlacklisted) {
            return res.status(401).json({ message: "Token revoked. Please login again." });
        }
        // Verify JWT
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        req.userId = decoded.id;
        next();
    }
    catch (error) {
        return res.status(401).json({ message: "Invalid or expired session" });
    }
};
//# sourceMappingURL=auth.js.map