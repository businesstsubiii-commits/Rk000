export async function onrequest(context){
const{result} = await content.env.db.prepare("select * from products").all();
return response.json(results);
}
