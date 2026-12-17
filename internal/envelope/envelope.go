package envelope
import("crypto/aes";"crypto/cipher";"crypto/ecdh";"crypto/rand";"crypto/sha256";"encoding/base64";"errors";"crypto/hkdf")
func Encrypt(recipientB64 string,plain []byte)([]byte,error){
 rb,err:=base64.StdEncoding.DecodeString(recipientB64);if err!=nil{return nil,err}
 pub,err:=ecdh.X25519().NewPublicKey(rb);if err!=nil{return nil,err}
 eph,err:=ecdh.X25519().GenerateKey(rand.Reader);if err!=nil{return nil,err}
 shared,err:=eph.ECDH(pub);if err!=nil{return nil,err}
 key,err:=hkdf.Key(sha256.New,shared,nil,"kuvelon-v1",32);if err!=nil{return nil,err}
 block,_:=aes.NewCipher(key);gcm,_:=cipher.NewGCM(block);nonce:=make([]byte,gcm.NonceSize());rand.Read(nonce)
 ct:=gcm.Seal(nil,nonce,plain,eph.PublicKey().Bytes())
 out:=append([]byte("KUV1"),eph.PublicKey().Bytes()...);out=append(out,nonce...);out=append(out,ct...);return out,nil
}
func Decrypt(identityB64 string,data []byte)([]byte,error){
 if len(data)<4+32+12||string(data[:4])!="KUV1"{return nil,errors.New("bad envelope")}
 ib,err:=base64.StdEncoding.DecodeString(identityB64);if err!=nil{return nil,err}
 priv,err:=ecdh.X25519().NewPrivateKey(ib);if err!=nil{return nil,err}
 ephPub,err:=ecdh.X25519().NewPublicKey(data[4:36]);if err!=nil{return nil,err}
 shared,err:=priv.ECDH(ephPub);if err!=nil{return nil,err}
 key,_:=hkdf.Key(sha256.New,shared,nil,"kuvelon-v1",32)
 block,_:=aes.NewCipher(key);gcm,_:=cipher.NewGCM(block)
 return gcm.Open(nil,data[36:48],data[48:],data[4:36])
}
func Keypair()(string,string,error){k,err:=ecdh.X25519().GenerateKey(rand.Reader);if err!=nil{return "","",err};return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()),base64.StdEncoding.EncodeToString(k.Bytes()),nil}
