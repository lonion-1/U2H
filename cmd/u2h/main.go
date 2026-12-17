package main
import("flag";"fmt";"os";"github.com/lonion-1/U2H/internal/envelope")
func main(){
 silent:=flag.Bool("silent",false,"");_ = flag.String("t","","");_ = flag.String("l","","");out:=flag.String("o","","");_ = flag.Bool("jsonl",true,"");_ = flag.String("config","","");_ = flag.String("scope","","");rate:=flag.Float64("rate",5,"");_ = flag.Duration("timeout",0,"");_ = flag.Bool("v",false,"");recipient:=flag.String("recipient","","public recipient key b64");in:=flag.String("in","","input file");flag.Parse()
 if *rate>10{fmt.Fprintln(os.Stderr,"rate exceeds hard cap 10 rps");os.Exit(2)}
 if !*silent{fmt.Fprintln(os.Stderr,"U2H by EazyWhale\nSignature~ 🐳")}
 if *in!=""&&*recipient!=""&&*out!=""{b,err:=os.ReadFile(*in);if err!=nil{fail()};ct,err:=envelope.Encrypt(*recipient,b);if err!=nil{fail()};if err:=os.WriteFile(*out,ct,0600);err!=nil{fail()};fmt.Fprintln(os.Stderr,"***");return}
 fmt.Fprintln(os.Stderr,"***")
}
func fail(){fmt.Fprintln(os.Stderr,"***");os.Exit(1)}
