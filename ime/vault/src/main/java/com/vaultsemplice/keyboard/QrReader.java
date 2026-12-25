package com.vaultsemplice.keyboard;

import android.graphics.Bitmap;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.LuminanceSource;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.ReaderException;
import com.google.zxing.common.GlobalHistogramBinarizer;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import java.util.EnumMap;
import java.util.Map;

/** Finds a QR code in a picture. */
final class QrReader {
    private QrReader() {}

    static String read(Bitmap b) {
        int w = b.getWidth(), h = b.getHeight();
        int[] px = new int[w * h];
        b.getPixels(px, 0, w, 0, 0, w, h);
        // transparent pictures: the paper is white
        for (int i = 0; i < px.length; i++) if ((px[i] >>> 24) < 128) px[i] = 0xFFFFFFFF;
        return read(px, w, h);
    }

    static String read(int[] px, int w, int h) {
        LuminanceSource s = new RGBLuminanceSource(w, h, px);
        Map<DecodeHintType, Object> hints = new EnumMap<>(DecodeHintType.class);
        hints.put(DecodeHintType.TRY_HARDER, true);
        for (LuminanceSource x : new LuminanceSource[] {s, s.invert()}) {
            for (int i = 0; i < 2; i++) {
                try {
                    return new QRCodeReader().decode(new BinaryBitmap(i == 0 ? new HybridBinarizer(x) : new GlobalHistogramBinarizer(x)), hints).getText();
                } catch (ReaderException e) {
                    // next way of separating dark from light
                }
            }
        }
        return null;
    }
}
