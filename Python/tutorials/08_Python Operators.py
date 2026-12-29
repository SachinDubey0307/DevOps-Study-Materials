x = 15
y = 4

print(x + y)
print(x - y)
print(x * y)
print(x / y)
print(x % y)
print(x ** y)
print(x // y)

#print("========================= Python Assignment Operators =================================")

'''
Arithmetic Operators: 

=	x = 5	x = 5	    
+=	x += 3	x = x + 3	
-=	x -= 3	x = x - 3	
*=	x *= 3	x = x * 3	
/=	x /= 3	x = x / 3	
%=	x %= 3	x = x % 3	 
//=	x //= 3	x = x // 3	
**=	x **= 3	x = x ** 3	
&=	x &= 3	x = x & 3	
\|=	x \|= 3	x = x \| 3
^=	x ^= 3	x = x ^ 3
>>=	x >>= 3	x = x >> 3
<<=	x <<= 3	x = x << 3
:=	print(x := 3)	x = 3, print(x)	


Python Assignment Operators:

Operator	Example   	Same As	
=	         x = 5	    x = 5	
+=	        x += 3	    x = x + 3	
-=	        x -= 3	    x = x - 3	
*=	        x *= 3   	x = x * 3	
/=	        x /= 3	    x = x / 3	
%=	        x %= 3	    x = x % 3	
//=	        x //= 3	    x = x // 3	
**=      	x **= 3	    x = x ** 3	
&=	        x &= 3   	x = x & 3	
|=	        x |= 3	    x = x | 3	
^=	        x ^= 3	    x = x ^ 3	
>>=      	x >>= 3	    x = x >> 3	
<<=	        x <<= 3	    x = x << 3	
:=	     print(x := 3)	x = 3



'''

#print("========================= Python Ternary Operators =================================")

ternaryops=5

x="weekend" if ternaryops>6 else "weekday "
print (x)

y= "sunday" if ternaryops==7 else "monday" if ternaryops==1 else "tuesday" if ternaryops>=5 else "holiday"
print(y)




#print("========================= Python Comparison Operators =================================")

num1= 10
num2= 20

x= "true" if num1==num2 else "false" 
print(x)

x= "true" if num1!=num2 else "false"
print(x)

x= "true" if num1>num2 else "false"
print(x)

x= "true" if num1>=num2 else "false"
print(x)

x= "true" if num1<num2 else "false"
print(x)


x= "true" if num1<=num2 else "false"
print(x)

x= "true" if num1 is num2 else "false"
print(x)

x= (50 < num2  <=30)
print(x)


#print("========================= Python Logical Operators =================================")

# Logical Operators

'''

Logical operators are used to combine conditional statements.

| Operator | Description                                             | Example                |
| :------: | :------------------------------------------------------ | :--------------------- |
|  `and`   | Returns `True` if both statements are true              | `x < 5 and x < 10`     |
|   `or`   | Returns `True` if one of the statements is true         | `x < 5 or x < 4`       |
|  `not`   | Reverses the result: returns `False` if result is true  | `not(x < 5 and x < 10)`|


'''


# print("========================= Python Membership Operators =================================")

x= ["true","flase"]

print("true" in x)
print ("yes" in x)

# print("========================= Python Operator Precedence =================================")
value=((5+5)+(5+5))

print(value)



